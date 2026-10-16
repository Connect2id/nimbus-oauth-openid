/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.openid.federation.sdk.utils;


import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.factories.DefaultJWSSignerFactory;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerifierFactory;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;

import java.security.PublicKey;
import java.util.List;
import java.util.Map;
import java.util.Objects;


/**
 * Federation JWT utilities.
 */
public final class JWTUtils {


        /**
         * Resolves the signing JWS algorithm for the specified JWK.
         *
         * @param jwk The JWK. Must not be {@code null}.
         *
         * @return The JWS algorithm.
         *
         * @throws JOSEException If the resolution failed.
         */
        public static JWSAlgorithm resolveSigningAlgorithm(final JWK jwk)
                throws JOSEException {

                KeyType jwkType = jwk.getKeyType();

                if (KeyType.RSA.equals(jwkType)) {
                        if (jwk.getAlgorithm() != null) {
                                return new JWSAlgorithm(jwk.getAlgorithm().getName());
                        } else {
                                return JWSAlgorithm.RS256; // assume RS256 as default
                        }
                } else if (KeyType.EC.equals(jwkType)) {
                        ECKey ecJWK = jwk.toECKey();
                        if (jwk.getAlgorithm() != null) {
                                return new JWSAlgorithm(ecJWK.getAlgorithm().getName());
                        } else {
                                if (Curve.P_256.equals(ecJWK.getCurve())) {
                                        return JWSAlgorithm.ES256;
                                } else if (Curve.P_384.equals(ecJWK.getCurve())) {
                                        return JWSAlgorithm.ES384;
                                } else if (Curve.P_521.equals(ecJWK.getCurve())) {
                                        return JWSAlgorithm.ES512;
                                } else if (Curve.SECP256K1.equals(ecJWK.getCurve())) {
                                        return JWSAlgorithm.ES256K;
                                } else {
                                        throw new JOSEException("Unsupported ECDSA curve: " + ecJWK.getCurve());
                                }
                        }
                } else if (KeyType.OKP.equals(jwkType)) {
                        OctetKeyPair okp = jwk.toOctetKeyPair();
                        if (Curve.Ed25519.equals(okp.getCurve())) {
                                return JWSAlgorithm.EdDSA;
                        } else {
                                throw new JOSEException("Unsupported EdDSA curve: " + okp.getCurve());
                        }
                } else {
                        throw new JOSEException("Unsupported JWK type: " + jwkType);
                }
        }


        /**
         * Signs the specified JWT claims set.
         *
         * @param signingJWK The signing JWK. Must not be {@code null}.
         * @param alg        The JWS algorithm. Must not be {@code null}.
         * @param type       The JOSE object type. Must not be {@code null}.
         * @param claimsSet  The JWT claims set.
         *
         * @return The signed JWT.
         *
         * @throws JOSEException If signing failed.
         */
        public static SignedJWT sign(final JWK signingJWK,
                                     final JWSAlgorithm alg,
                                     final JOSEObjectType type,
                                     final JWTClaimsSet claimsSet)
                throws JOSEException {

                return sign(signingJWK, alg, type, null, claimsSet);
        }


        /**
         * Signs the specified JWT claims set with optional additional JWS header parameters.
         *
         * @param signingJWK        The signing JWK. Must not be {@code null}.
         * @param alg               The JWS algorithm. Must not be {@code null}.
         * @param type              The JOSE object type. Must not be {@code null}.
         * @param additionalHeaders Optional additional custom JWS header parameters, {@code null}
         *                          if none.
         * @param claimsSet         The JWT claims set.
         *
         * @return The signed JWT.
         *
         * @throws JOSEException If signing failed.
         */
        public static SignedJWT sign(final JWK signingJWK,
                                     final JWSAlgorithm alg,
                                     final JOSEObjectType type,
                                     final Map<String, Object> additionalHeaders,
                                     final JWTClaimsSet claimsSet)
                throws JOSEException {

                if (signingJWK.getKeyID() == null) {
                        throw new JOSEException("The signing JWK must include a kid");
                }

                JWSSigner jwsSigner = new DefaultJWSSignerFactory().createJWSSigner(signingJWK, alg);

                JWSHeader.Builder headerBuilder = new JWSHeader.Builder(alg)
                        .type(Objects.requireNonNull(type))
                        .keyID(signingJWK.getKeyID());

                if (additionalHeaders != null) {
                        for (Map.Entry<String, Object> header: additionalHeaders.entrySet()) {
                                headerBuilder.customParam(header.getKey(), header.getValue());
                        }
                }

                SignedJWT jwt = new SignedJWT(headerBuilder.build(), claimsSet);
                jwt.sign(jwsSigner);
                return jwt;
        }


        /**
         * Verifies the signature of the specified JWT.
         *
         * @param jwt              The signed JWT. Must not be {@code null}.
         * @param jwkSet           The JWK set for the signature verification. Must not be
         *                         {@code null}.
         * @param permittedJWSAlgs The permitted JWS algorithms. Must not be {@code null}.
         *
         * @return The thumbprint of the JWK used to successfully verify the signature.
         *
         * @throws BadJOSEException If the signature is invalid or the JWS algorithm is not
         *                          permitted.
         * @throws JOSEException    If an internal JOSE exception occurred.
         */
        public static Base64URL verifySignature(final SignedJWT jwt,
                                                final JWKSet jwkSet,
                                                final List<JWSAlgorithm> permittedJWSAlgs)
                throws BadJOSEException, JOSEException {

                Objects.requireNonNull(jwt);
                Objects.requireNonNull(jwkSet);
                Objects.requireNonNull(permittedJWSAlgs);

                JWSAlgorithm headerAlg = jwt.getHeader().getAlgorithm();
                if (!permittedJWSAlgs.contains(headerAlg)) {
                        throw new BadJOSEException("JWT rejected: JWS algorithm not permitted: " + headerAlg);
                }

                JWKMatcher jwkMatcher = JWKMatcher.forJWSHeader(jwt.getHeader());
                if (jwkMatcher == null) {
                        throw new BadJOSEException("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found");
                }

                List<JWK> jwkMatches = new JWKSelector(jwkMatcher).select(jwkSet);

                if (jwkMatches.isEmpty()) {
                        throw new BadJOSEException("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found");
                }

                JWSVerifierFactory verifierFactory = new DefaultJWSVerifierFactory();

                for (JWK candidateJWK: jwkMatches) {

                        if (candidateJWK instanceof AsymmetricJWK) {
                                PublicKey publicKey = ((AsymmetricJWK)candidateJWK).toPublicKey();
                                JWSVerifier jwsVerifier = verifierFactory.createJWSVerifier(jwt.getHeader(), publicKey);
                                if (jwt.verify(jwsVerifier)) {
                                        // success
                                        return candidateJWK.computeThumbprint();
                                }
                        }
                }

                throw new BadJOSEException("JWT rejected: Invalid signature");
        }


        /**
         * Parses the claims of the specified signed JWT.
         *
         * @param jwt The signed JWT. Must not be {@code null}.
         *
         * @return The JWT claims set.
         *
         * @throws ParseException If parsing failed.
         */
        public static JWTClaimsSet parseSignedJWTClaimsSet(final SignedJWT jwt)
                throws ParseException {

                try {
                        return requireSigned(jwt).getJWTClaimsSet();
                } catch (java.text.ParseException e) {
                        throw new ParseException(e.getMessage(), e);
                }
        }


        /**
         * Ensures the specified JWS header contains the specified type and a key ID is present.
         *
         * @param header The JWS header. Must not be {@code null}.
         * @param type   The expected JOSE object type. Must not be {@code null}.
         *
         * @throws ParseException If the JWS header doesn't contain the specified type and/or has no
         *                        key ID.
         */
        public static void ensureTypeAndKeyIDPresent(final JWSHeader header,
                                                     final JOSEObjectType type)
                throws ParseException {

                if (!type.equals(header.getType())) {
                        throw new ParseException("Invalid or missing JWT typ (type) header");
                }

                if (header.getKeyID() == null) {
                        throw new ParseException("Missing JWT kid (key ID) header");
                }
        }


        /**
         * Requires the specified JWT to be in a signed state.
         *
         * @param jwt The signed JWT. Must not be {@code null}.
         *
         * @return The signed JWT.
         *
         * @throws IllegalArgumentException If the JWT is not in a signed state.
         */
        public static SignedJWT requireSigned(final SignedJWT jwt) {

                if (JWSObject.State.UNSIGNED.equals(jwt.getState())) {
                        throw new IllegalArgumentException("The JWT must be signed");
                }
                return jwt;
        }


        private JWTUtils() {
        }
}
