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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateStatementTest {


        // private static EntityID SUPERIOR_ID = new
        // EntityID("https://int.example.com");
        // EntityID("https://int.example.com");
        private static final Issuer ISS = new Issuer("https://int.example.com");


        private static final Subject SUB = new Subject("https://rp.example.com");


        private static final Date IAT = DateUtils.nowWithSecondsPrecision();


        private static final Date EXP = new Date(IAT.getTime() + 60 * 60 * 1000);


        private static final RSAKey RSA_JWK;


        private static final JWKSet JWK_SET;


        private static final RSAKey SUPERIOR_RSA_JWK;


        private static final JWKSet SUPERIOR_JWK_SET;


        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(4096)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        JWK_SET = new JWKSet(RSA_JWK);
                        SUPERIOR_RSA_JWK = new RSAKeyGenerator(4096)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        SUPERIOR_JWK_SET = new JWKSet(SUPERIOR_RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void roundTrip()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());
                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                String jwtString = statement.getSignedJWT().serialize();

                SubordinateStatement parsedStatement = SubordinateStatement.parse(jwtString);

                // Verify signature of SS using the superior's JWK set
                Base64URL jwkThumbprint = parsedStatement.verifySignature(SUPERIOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                assertEquals(SUPERIOR_RSA_JWK.computeThumbprint(), jwkThumbprint);

                SubordinateStatementClaimsSet receivedClaimsSet = parsedStatement.getClaimsSet();
                assertEquals(claimsSet, receivedClaimsSet);

                // Test isExpired
                assertFalse(claimsSet.isExpired(EXP));
                assertTrue(claimsSet.isExpired(new Date(EXP.getTime() + 1000)));
        }


        @Test
        void parseIllegalJWT() {

                try {
                        SubordinateStatement.parse("a.b.c");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid entity statement: Invalid JWS header: Invalid JSON object",
                                     e.getMessage());
                }
        }


        @Test
        void illegalClaimsSet()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWTClaimsSet brokenJWTClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .subject(null)
                        .build();
                assertNull(brokenJWTClaimsSet.getClaims().get("sub"));

                SignedJWT signedJWT = JWTUtils.sign(SUPERIOR_RSA_JWK, JWSAlgorithm.RS256,
                                                    SubordinateStatement.JOSE_OBJECT_TYPE,
                                                    brokenJWTClaimsSet);
                String jwtString = signedJWT.serialize();

                try {
                        SubordinateStatement.parse(jwtString);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid subordinate statement: Missing or invalid sub", e.getMessage());

                }
        }


        @Test
        void rejectSignWhenSubordinateJWKSetMissing()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());

                // Remove the jwks claim so getJWKSet() returns null
                claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, null);
                assertNull(claimsSet.getJWKSet());

                try {
                        SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("Missing subordinate statement jwks", e.getMessage());
                }
        }


        @Test
        void rejectSignWhenSigningJWKPresentInSubordinateJWKSet()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());

                try {
                        SubordinateStatement.sign(claimsSet, RSA_JWK);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The signing JWK must not be present in the subordinate statement jwks",
                                     e.getMessage());
                }
        }


        @Test
        void issuerAndSubjectNotEqual()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());
                claimsSet.setIssuer(new Issuer(SUB.getValue()));

                try {
                        SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The iss and sub must be different", e.getMessage());
                }
        }


        @Test
        void invalidSignature()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());
                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                String jwtString = statement.getSignedJWT().serialize();
                // System.out.println(jwtString);

                Base64URL[] jwtParts = JWSObject.split(jwtString);
                assertEquals(3, jwtParts.length);

                jwtParts[2] = new Base64URL("abc123");

                jwtString = jwtParts[0] + "." + jwtParts[1] + "." + jwtParts[2];

                SubordinateStatement parsedStatement = SubordinateStatement.parse(jwtString);
                try {
                        parsedStatement.verifySignature(SUPERIOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Invalid signature", e.getMessage());
                }
        }

        // AI Generated Test


        // Covers SubordinateStatement.sign(claimsSet, jwk, jwsAlg) — the 3-arg
        // overload not exercised by the pre-existing tests. Asserts only on the
        // JWS header fields produced by this overload (alg, typ, kid); signature
        // verification is already covered by testRoundTrip and testInvalidSignature.
        @Test
        void signWithExplicitAlgorithm()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());

                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK,
                                                                           JWSAlgorithm.RS256);

                JWSHeader header = statement.getSignedJWT().getHeader();
                assertEquals(JWSAlgorithm.RS256, header.getAlgorithm());
                assertEquals(SubordinateStatement.JOSE_OBJECT_TYPE, header.getType());
                assertEquals(SUPERIOR_RSA_JWK.getKeyID(), header.getKeyID());
                assertEquals(3, header.toJSONObject().size());
        }


        // Covers SubordinateStatement.parse(SignedJWT) — the overload that does
        // not pass through SignedJWT.parse(String). The unique guarantee here is
        // that the supplied SignedJWT instance is retained (not re-parsed), which
        // assertSame proves; claims-set equality after a round trip is already
        // covered by testRoundTrip and is not reasserted.
        @Test
        void parseFromSignedJWT()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());
                SignedJWT signedJWT = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK).getSignedJWT();

                SubordinateStatement parsedStatement = SubordinateStatement.parse(signedJWT);

                assertSame(signedJWT, parsedStatement.getSignedJWT());
        }


        // Covers the kid-header validation path of SubordinateStatement.parse(String).
        // Asserts only the wrapped error message specific to a missing kid; the
        // generic illegal-JWT and missing-claim paths are covered by
        // testParseIllegalJWT and testIllegalClaimsSet.
        @Test
        void parseMissingKeyIDHeader()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());
                JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .type(SubordinateStatement.JOSE_OBJECT_TYPE)
                        .build();
                SignedJWT jwt = new SignedJWT(header, claimsSet.toJWTClaimsSet());
                jwt.sign(new RSASSASigner(SUPERIOR_RSA_JWK));

                try {
                        SubordinateStatement.parse(jwt.serialize());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid subordinate statement: Missing JWT kid (key ID) header", e.getMessage());
                }
        }


        // Covers the typ-header validation path of SubordinateStatement.parse(String).
        // Asserts only the wrapped error message specific to a missing/invalid typ.
        @Test
        void parseMissingTypeHeader()
                throws Exception {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                            JWK_SET.toPublicJWKSet());
                JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(SUPERIOR_RSA_JWK.getKeyID())
                        .build();
                SignedJWT jwt = new SignedJWT(header, claimsSet.toJWTClaimsSet());
                jwt.sign(new RSASSASigner(SUPERIOR_RSA_JWK));

                try {
                        SubordinateStatement.parse(jwt.serialize());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid subordinate statement: Invalid or missing JWT typ (type) header",
                                     e.getMessage());
                }
        }


        @Test
        void equalsSameInstance()
                throws Exception {

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        ISS,
                        SUB,
                        IAT,
                        EXP,
                        JWK_SET.toPublicJWKSet());

                SubordinateStatement ss = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);

                assertEquals(ss, ss);
                assertEquals(ss.hashCode(), ss.hashCode());
        }


        @Test
        void equalsNull()
                throws Exception {

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        ISS,
                        SUB,
                        IAT,
                        EXP,
                        JWK_SET.toPublicJWKSet());

                SubordinateStatement ss = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);

                assertNotEquals(null, ss);
        }


        @Test
        void equalsSameSerializedJWT()
                throws Exception {

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        ISS,
                        SUB,
                        IAT,
                        EXP,
                        JWK_SET.toPublicJWKSet());

                SubordinateStatement ss = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                SubordinateStatement parsedSS = SubordinateStatement.parse(ss.getSignedJWT().serialize());

                assertEquals(ss, parsedSS);
                assertEquals(parsedSS, ss);
                assertEquals(ss.hashCode(), parsedSS.hashCode());
        }


        @Test
        void equalsDifferentObjectType()
                throws Exception {

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        ISS,
                        SUB,
                        IAT,
                        EXP,
                        JWK_SET.toPublicJWKSet());

                SubordinateStatement ss = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);

                assertNotEquals(ss, ss.getSignedJWT().serialize());
        }


        @Test
        void equalsDifferentSerializedJWT()
                throws Exception {

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        ISS,
                        SUB,
                        IAT,
                        EXP,
                        JWK_SET.toPublicJWKSet());

                SubordinateStatement ss1 = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);

                SubordinateStatementClaimsSet otherClaimsSet = new SubordinateStatementClaimsSet(
                        ISS,
                        SUB,
                        new Date(IAT.getTime() + 1000L),
                        EXP,
                        JWK_SET.toPublicJWKSet());

                SubordinateStatement ss2 = SubordinateStatement.sign(otherClaimsSet, SUPERIOR_RSA_JWK);

                assertNotEquals(ss1, ss2);
                assertNotEquals(ss2, ss1);
        }


        @Test
        void equalsSameClaimsSignedTwice()
                throws Exception {

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        ISS,
                        SUB,
                        IAT,
                        EXP,
                        JWK_SET.toPublicJWKSet());

                SubordinateStatement ss1 = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                SubordinateStatement ss2 = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);

                assertEquals(ss1, ss2);
                assertEquals(ss1.hashCode(), ss2.hashCode());
        }
}
