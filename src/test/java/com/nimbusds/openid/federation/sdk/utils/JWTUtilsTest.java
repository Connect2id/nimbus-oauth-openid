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
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;


class JWTUtilsTest {


        @Test
        void resolveSigningAlgorithm()
                throws Exception {

                // RSA
                assertEquals(JWSAlgorithm.RS256, JWTUtils.resolveSigningAlgorithm(new RSAKeyGenerator(2048).generate()));

                // EC
                assertEquals(JWSAlgorithm.ES256, JWTUtils.resolveSigningAlgorithm(new ECKeyGenerator(Curve.P_256).generate()));
                assertEquals(JWSAlgorithm.ES384, JWTUtils.resolveSigningAlgorithm(new ECKeyGenerator(Curve.P_384).generate()));
                assertEquals(JWSAlgorithm.ES512, JWTUtils.resolveSigningAlgorithm(new ECKeyGenerator(Curve.P_521).generate()));
                assertEquals(JWSAlgorithm.ES256K, JWTUtils.resolveSigningAlgorithm(new ECKeyGenerator(Curve.SECP256K1).provider(BouncyCastleProviderSingleton.getInstance()).generate()));

                // EdDSA
                assertEquals(JWSAlgorithm.EdDSA, JWTUtils.resolveSigningAlgorithm(new OctetKeyPairGenerator(Curve.Ed25519).generate()));

                // Unsupported
                try {
                        JWTUtils.resolveSigningAlgorithm(new OctetSequenceKeyGenerator(128).generate());
                        fail();
                } catch (JOSEException e) {
                        assertEquals("Unsupported JWK type: " + KeyType.OCT, e.getMessage());
                }
        }


        @Test
        void signAndVerify()
                throws Exception {

                JWK jwk = new RSAKeyGenerator(2048).keyID("1").generate();
                JWSAlgorithm alg = JWTUtils.resolveSigningAlgorithm(jwk);
                JOSEObjectType type = JOSEObjectType.JWT;
                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder().subject("alice").build();

                SignedJWT jwt = JWTUtils.sign(jwk, alg, type, claimsSet);
                assertEquals(JWSObject.State.SIGNED, jwt.getState());

                assertEquals(alg, jwt.getHeader().getAlgorithm());
                assertEquals(type, jwt.getHeader().getType());
                assertEquals(jwk.getKeyID(), jwt.getHeader().getKeyID());
                assertEquals(3, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet, JWTUtils.parseSignedJWTClaimsSet(jwt));

                assertTrue(jwt.verify(new RSASSAVerifier(jwk.toRSAKey().toPublicJWK())));

                JWTUtils.verifySignature(jwt, new JWKSet(jwk.toPublicJWK()), Collections.singletonList(alg));
        }


        @Test
        void signMissingKeyID()
                throws Exception {

                JWK jwk = new RSAKeyGenerator(2048).generate();
                JWSAlgorithm alg = JWTUtils.resolveSigningAlgorithm(jwk);
                JOSEObjectType type = JOSEObjectType.JWT;
                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder().subject("alice").build();

                try {
                        JWTUtils.sign(jwk, alg, type, claimsSet);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The signing JWK must include a kid", e.getMessage());
                }

        }


        @Test
        void verifySignature()
                throws Exception {

                JWK jwk = new RSAKeyGenerator(2048).keyID("1").generate();
                JWSAlgorithm alg = JWTUtils.resolveSigningAlgorithm(jwk);
                JOSEObjectType type = JOSEObjectType.JWT;
                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder().subject("alice").build();

                SignedJWT jwt = JWTUtils.sign(jwk, alg, type, claimsSet);
                assertEquals(ThumbprintUtils.compute(jwk), JWTUtils.verifySignature(
                        jwt,
                        new JWKSet(jwk),
                        Collections.singletonList(alg)
                ));

                // No key match
                try {
                        JWTUtils.verifySignature(
                                jwt,
                                new JWKSet(new ECKeyGenerator(Curve.P_256).generate().toPublicJWK()), // another key
                                Collections.singletonList(alg)
                        );
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found", e.getMessage());
                }

                // Bad signature
                try {
                        SignedJWT badJWT = SignedJWT.parse(jwt.getHeader().toBase64URL() + "." + jwt.getPayload().toBase64URL() + "." + "xxx");

                        JWTUtils.verifySignature(
                                badJWT,
                                new JWKSet(jwk),
                                Collections.singletonList(alg)
                        );
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Invalid signature", e.getMessage());
                }
        }


        @Test
        void verifySignatureUnsupportedAlg()
                throws Exception {

                JWK jwk = new RSAKeyGenerator(2048).keyID("1").generate();

                JWSAlgorithm jwsAlg = new JWSAlgorithm("unsupported-jws-alg");
                JWSHeader jwsHeader = new JWSHeader.Builder(jwsAlg)
                        .type(EntityConfiguration.JOSE_OBJECT_TYPE)
                        .keyID("1")
                        .build();
                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder().subject("alice").build();

                SignedJWT jwt = new SignedJWT(jwsHeader, claimsSet);
                jwt.sign(new JWSSigner() {
                        @Override
                        public Base64URL sign(JWSHeader header, byte[] signingInput) {
                                return new Base64URL("unsupported+signature+xyz");
                        }


                        @Override
                        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
                                return Collections.singleton(jwsAlg);
                        }


                        @Override
                        public JCAContext getJCAContext() {
                                return null;
                        }
                });

                try {
                        JWTUtils.verifySignature(jwt, new JWKSet(jwk.toPublicJWK()), FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: JWS algorithm not permitted: unsupported-jws-alg", e.getMessage());
                }
        }


        @Test
        void parseSignedJWTClaimsSetNotSigned()
                throws Exception {

                SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), new JWTClaimsSet.Builder().subject("alice").build());

                try {
                        JWTUtils.parseSignedJWTClaimsSet(jwt);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The JWT must be signed", e.getMessage());
                }
        }


        @Test
        void parseSignedJWTClaimsSetParseExceptionDueToIllegalClaimsFormat()
                throws Exception {

                RSAKey key = new RSAKeyGenerator(2048).generate();

                JWSObject jwsObject = new JWSObject(new JWSHeader(JWSAlgorithm.RS256), new Payload("abc"));
                jwsObject.sign(new RSASSASigner(key));

                SignedJWT jwt = SignedJWT.parse(jwsObject.serialize());

                try {
                        JWTUtils.parseSignedJWTClaimsSet(jwt);
                        fail();
                } catch (com.nimbusds.oauth2.sdk.ParseException e) {
                        assertEquals("Payload of JWS object is not a valid JSON object", e.getMessage());
                }
        }


        @Test
        void signWithAdditionalHeaders()
                throws Exception {

                JWK jwk = new RSAKeyGenerator(2048).keyID("1").generate();
                JWSAlgorithm alg = JWTUtils.resolveSigningAlgorithm(jwk);
                JOSEObjectType type = JOSEObjectType.JWT;
                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder().subject("alice").build();

                Map<String, Object> additionalHeaders = new LinkedHashMap<>();
                additionalHeaders.put("custom_string", "value");
                additionalHeaders.put("custom_number", 123L);

                SignedJWT jwt = JWTUtils.sign(jwk, alg, type, additionalHeaders, claimsSet);
                assertEquals(JWSObject.State.SIGNED, jwt.getState());

                assertEquals(alg, jwt.getHeader().getAlgorithm());
                assertEquals(type, jwt.getHeader().getType());
                assertEquals(jwk.getKeyID(), jwt.getHeader().getKeyID());
                assertEquals("value", jwt.getHeader().getCustomParam("custom_string"));
                assertEquals(123L, jwt.getHeader().getCustomParam("custom_number"));
                assertEquals(5, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet, JWTUtils.parseSignedJWTClaimsSet(jwt));

                assertTrue(jwt.verify(new RSASSAVerifier(jwk.toRSAKey().toPublicJWK())));

                JWTUtils.verifySignature(jwt, new JWKSet(jwk.toPublicJWK()), Collections.singletonList(alg));
        }


        @Test
        void signWithAdditionalHeadersNull()
                throws Exception {

                JWK jwk = new RSAKeyGenerator(2048).keyID("1").generate();
                JWSAlgorithm alg = JWTUtils.resolveSigningAlgorithm(jwk);
                JOSEObjectType type = JOSEObjectType.JWT;
                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder().subject("alice").build();

                SignedJWT jwt = JWTUtils.sign(jwk, alg, type, null, claimsSet);
                assertEquals(JWSObject.State.SIGNED, jwt.getState());

                assertEquals(alg, jwt.getHeader().getAlgorithm());
                assertEquals(type, jwt.getHeader().getType());
                assertEquals(jwk.getKeyID(), jwt.getHeader().getKeyID());
                assertEquals(3, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet, JWTUtils.parseSignedJWTClaimsSet(jwt));

                assertTrue(jwt.verify(new RSASSAVerifier(jwk.toRSAKey().toPublicJWK())));
        }


        @Test
        void signWithAdditionalHeadersMissingKeyID()
                throws Exception {

                JWK jwk = new RSAKeyGenerator(2048).generate();
                JWSAlgorithm alg = JWTUtils.resolveSigningAlgorithm(jwk);
                JOSEObjectType type = JOSEObjectType.JWT;
                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder().subject("alice").build();

                Map<String, Object> additionalHeaders = new LinkedHashMap<>();
                additionalHeaders.put("custom_string", "value");

                try {
                        JWTUtils.sign(jwk, alg, type, additionalHeaders, claimsSet);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The signing JWK must include a kid", e.getMessage());
                }
        }


        @Test
        void requireSigned()
                throws Exception {

                SignedJWT jwt = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                        new JWTClaimsSet.Builder().subject("alice").build()
                );

                assertEquals(JWSObject.State.UNSIGNED, jwt.getState());

                try {
                        JWTUtils.requireSigned(jwt);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The JWT must be signed", e.getMessage());
                }

                RSAKey jwk = new RSAKeyGenerator(2048).generate();
                jwt.sign(new RSASSASigner(jwk));

                assertEquals(JWSObject.State.SIGNED, jwt.getState());

                JWTUtils.requireSigned(jwt);

                jwt = SignedJWT.parse(jwt.serialize());

                assertEquals(JWSObject.State.SIGNED, jwt.getState());

                JWTUtils.requireSigned(jwt);

                jwt.verify(new RSASSAVerifier(jwk));

                assertEquals(JWSObject.State.VERIFIED, jwt.getState());

                JWTUtils.requireSigned(jwt);
        }
}
