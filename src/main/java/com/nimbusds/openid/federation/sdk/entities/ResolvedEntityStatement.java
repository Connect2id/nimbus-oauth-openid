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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.factories.DefaultJWSSignerFactory;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationJWT;
import com.nimbusds.openid.federation.sdk.trust.InvalidTrustChainException;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.LinkedList;
import java.util.List;
import java.util.Objects;


/**
 * Resolved entity statement.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.3.2.
 * </ul>
 */
@Immutable
public final class ResolvedEntityStatement extends OpenIDFederationJWT {


        /**
         * The JOSE object type ({@code resolve-response+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("resolve-response+jwt");


        /**
         * The content type ({@code application/resolve-response+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * The name of the optional {@code trust_chain} JWS header parameter for the issuer
         * trust chain.
         */
        public static final String TRUST_CHAIN_HEADER_PARAM_NAME = "trust_chain";


        /**
         * Creates a new resolved entity statement.
         *
         * @param jwt       The resolved entity statement as signed JWT. Must not be {@code null}.
         * @param claimsSet The resolved entity statement claims set. Must not be {@code null}.
         */
        private ResolvedEntityStatement(final SignedJWT jwt,
                                        final ResolvedEntityStatementClaimsSet claimsSet) {

                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }


        @Override
        public ResolvedEntityStatementClaimsSet getClaimsSet() {
                return (ResolvedEntityStatementClaimsSet)super.getClaimsSet();
        }


        /**
         * Gets the issuer trust chain. Corresponds to the optional {@code trust_chain} JWS
         * header parameter.
         *
         * @return The issuer trust chain, {@code null} if not specified or parsing failed.
         */
        public TrustChain getIssuerTrustChain() {

                Object value = getSignedJWT().getHeader()
                        .getCustomParam(TRUST_CHAIN_HEADER_PARAM_NAME);

                if (!(value instanceof List)) {
                        return null;
                }

                List<String> chainJWTs = new LinkedList<>();

                for (Object item: (List<?>)value) {
                        if (!(item instanceof String)) {
                                return null;
                        }
                        chainJWTs.add((String)item);
                }

                if (CollectionUtils.isEmpty(chainJWTs)) {
                        return null;
                }

                try {
                        return TrustChain.parseSerialized(chainJWTs);
                } catch (ParseException | InvalidTrustChainException e) {
                        return null;
                }
        }


        /**
         * Signs the specified resolved entity statement claims set.
         *
         * @param claimsSet  The resolved entity statement claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         *
         * @return The signed resolved entity statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static ResolvedEntityStatement sign(final ResolvedEntityStatementClaimsSet claimsSet,
                                                   final JWK signingJWK)
                throws JOSEException {

                return sign(claimsSet, null, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
        }


        /**
         * Signs the specified resolved entity statement claims set.
         *
         * @param claimsSet  The resolved entity statement claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID and not be
         *                   {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the JWK and not
         *                   {@code null}.
         *
         * @return The signed resolved entity statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static ResolvedEntityStatement sign(final ResolvedEntityStatementClaimsSet claimsSet,
                                                   final JWK signingJWK,
                                                   final JWSAlgorithm jwsAlg)
                throws JOSEException {

                return sign(claimsSet, null, signingJWK, jwsAlg);
        }


        /**
         * Signs the specified resolved entity statement claims set, optionally including the
         * issuer trust chain as a {@code trust_chain} JWS header parameter.
         *
         * @param claimsSet         The resolved entity statement claims set. Must not be
         *                          {@code null}.
         * @param issuerTrustChain  The issuer trust chain to include in the JWS header,
         *                          {@code null} if not specified.
         * @param signingJWK        The private signing JWK. Must contain a key ID and not be
         *                          {@code null}.
         * @param jwsAlg            The signing algorithm. Must be supported by the JWK and not
         *                          {@code null}.
         *
         * @return The signed resolved entity statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static ResolvedEntityStatement sign(final ResolvedEntityStatementClaimsSet claimsSet,
                                                   final TrustChain issuerTrustChain,
                                                   final JWK signingJWK,
                                                   final JWSAlgorithm jwsAlg)
                throws JOSEException {

                try {
                        if (issuerTrustChain == null) {
                                return new ResolvedEntityStatement(
                                        JWTUtils.sign(
                                                signingJWK,
                                                jwsAlg,
                                                JOSE_OBJECT_TYPE,
                                                claimsSet.toJWTClaimsSet()),
                                        claimsSet);
                        }

                        if (signingJWK.getKeyID() == null) {
                                throw new JOSEException("The signing JWK must include a kid");
                        }

                        JWSHeader header = new JWSHeader.Builder(jwsAlg)
                                .type(JOSE_OBJECT_TYPE)
                                .keyID(signingJWK.getKeyID())
                                .customParam(
                                        TRUST_CHAIN_HEADER_PARAM_NAME,
                                        issuerTrustChain.toSerializedJWTs())
                                .build();

                        SignedJWT jwt = new SignedJWT(header, claimsSet.toJWTClaimsSet());
                        jwt.sign(new DefaultJWSSignerFactory()
                                .createJWSSigner(signingJWK, jwsAlg));

                        return new ResolvedEntityStatement(jwt, claimsSet);
                } catch (ParseException e) {
                        throw new JOSEException(e.getMessage(), e);
                }
        }


        /**
         * Parses a resolved entity statement.
         *
         * @param jwt The resolved entity statement as a signed JWT. Must not be {@code null}.
         *
         * @return The resolved entity statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static ResolvedEntityStatement parse(final SignedJWT jwt)
                throws ParseException {

                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        return new ResolvedEntityStatement(
                                jwt,
                                new ResolvedEntityStatementClaimsSet(
                                        JWTUtils.parseSignedJWTClaimsSet(jwt)
                                )
                        );
                } catch (ParseException e) {
                        throw new ParseException("Invalid resolve statement: " + e.getMessage(), e);
                }
        }


        /**
         * Parses a resolved entity statement.
         *
         * @param jwtString The resolved entity statement as a signed JWT string. Must not be
         *                  {@code null}.
         *
         * @return The resolved entity statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static ResolvedEntityStatement parse(final String jwtString)
                throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid resolved entity statement: " + e.getMessage(), e);
                }
        }
}
