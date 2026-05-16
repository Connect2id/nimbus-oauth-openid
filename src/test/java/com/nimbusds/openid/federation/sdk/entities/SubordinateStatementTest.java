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

import java.net.URI;
import java.util.Date;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;

import org.junit.Test;

import static org.junit.Assert.*;

public class SubordinateStatementTest {

        // private static EntityID SUPERIOR_ID = new
        // EntityID("https://int.example.com");
        // EntityID("https://int.example.com");
        private static Issuer ISS = new Issuer("https://int.example.com");
        private static Subject SUB = new Subject("https://rp.example.com");
        private static Date IAT = DateUtils.nowWithSecondsPrecision();
        private static Date EXP = new Date(IAT.getTime() + 60 * 60 * 1000);
        private static RSAKey RSA_JWK;
        private static JWKSet JWK_SET;

        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(4096)
                                        .keyIDFromThumbprint(true)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .generate();
                        JWK_SET = new JWKSet(RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }

        @Test
        public void testJWK() {
                System.out.println(RSA_JWK.toPublicJWK().toJSONObject().keySet());
        }

        @Test
        public void testRoundTrip() throws JOSEException, ParseException, BadJOSEException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, RSA_JWK);
                String jwtString = statement.getSignedJWT().serialize();
                System.out.println(jwtString);

                SubordinateStatement parsedStatement = SubordinateStatement.parse(jwtString);

                // Verify signature of self-signed SS
                Base64URL jwkThumbprint = parsedStatement.verifySignature(JWK_SET);
                assertEquals(RSA_JWK.computeThumbprint(), jwkThumbprint);

                SubordinateStatementClaimsSet receivedClaimsSet = parsedStatement.getClaimsSet();
                assertEquals(claimsSet, receivedClaimsSet);
        }

        @Test
        public void testParseIllegalJWT() {

                try {
                        SubordinateStatement.parse("a.b.c");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid entity statement: Invalid JWS header: Invalid JSON object",
                                        e.getMessage());
                }
        }

        @Test
        public void testIllegalClaimsSet() throws ParseException, JOSEException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWTClaimsSet brokenJWTClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                                .subject(null)
                                .build();
                assertNull(brokenJWTClaimsSet.getClaims().get("sub"));

                SignedJWT signedJWT = JWTUtils.sign(RSA_JWK, JWSAlgorithm.RS256, SubordinateStatement.JOSE_OBJECT_TYPE,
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
        public void testIssuerAndSubjectNotEqual() throws ParseException, JOSEException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                claimsSet.setIssuer(new Issuer(SUB.getValue()));

                try {
                        SubordinateStatement.sign(claimsSet, RSA_JWK);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The iss and sub must be different", e.getMessage());
                }
        }

        @Test
        public void testInvalidSignature() throws JOSEException, java.text.ParseException, ParseException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, RSA_JWK);
                String jwtString = statement.getSignedJWT().serialize();
                // System.out.println(jwtString);

                Base64URL[] jwtParts = JWSObject.split(jwtString);
                assertEquals(3, jwtParts.length);

                jwtParts[2] = new Base64URL("abc123");

                jwtString = jwtParts[0] + "." + jwtParts[1] + "." + jwtParts[2];

                SubordinateStatement parsedStatement = SubordinateStatement.parse(jwtString);
                try {
                        parsedStatement.verifySignature(JWK_SET);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Invalid signature", e.getMessage());
                }
        }

        // AI Generated Test

        @Test
        public void testSignWithExplicitAlgorithm() throws JOSEException, BadJOSEException, ParseException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());

                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, RSA_JWK, JWSAlgorithm.RS256);

                assertNotNull(statement);
                assertEquals(JWSAlgorithm.RS256, statement.getSignedJWT().getHeader().getAlgorithm());
                assertEquals(SubordinateStatement.JOSE_OBJECT_TYPE, statement.getSignedJWT().getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), statement.getSignedJWT().getHeader().getKeyID());

                Base64URL jwkThumbprint = statement.verifySignature(JWK_SET);
                assertEquals(RSA_JWK.computeThumbprint(), jwkThumbprint);
        }

        @Test
        public void testParseFromSignedJWT() throws JOSEException, ParseException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, RSA_JWK);

                SignedJWT signedJWT = statement.getSignedJWT();
                SubordinateStatement parsedStatement = SubordinateStatement.parse(signedJWT);

                assertEquals(claimsSet, parsedStatement.getClaimsSet());
                assertSame(signedJWT, parsedStatement.getSignedJWT());
        }

        @Test
        public void testMissingKeyID() throws JOSEException, ParseException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(SubordinateStatement.JOSE_OBJECT_TYPE)
                                .build();

                SignedJWT jwt = new SignedJWT(jwsHeader, jwtClaimsSet);
                jwt.sign(new RSASSASigner(RSA_JWK));

                try {
                        SubordinateStatement.parse(jwt.serialize());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid subordinate statement: Missing JWT kid (key ID) header", e.getMessage());
                }
        }

        @Test
        public void testMissingType() throws JOSEException, ParseException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .keyID(RSA_JWK.getKeyID())
                                .build();

                SignedJWT jwt = new SignedJWT(jwsHeader, jwtClaimsSet);
                jwt.sign(new RSASSASigner(RSA_JWK));

                try {
                        SubordinateStatement.parse(jwt.serialize());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid subordinate statement: Invalid or missing JWT typ (type) header",
                                        e.getMessage());
                }
        }

        @Test
        public void testGetClaimsSet() throws JOSEException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());

                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, RSA_JWK);

                SubordinateStatementClaimsSet retrievedClaimsSet = statement.getClaimsSet();
                assertNotNull(retrievedClaimsSet);
                assertEquals(claimsSet, retrievedClaimsSet);
                assertEquals(ISS, retrievedClaimsSet.getIssuer());
                assertEquals(SUB, retrievedClaimsSet.getSubject());
                assertEquals(IAT, retrievedClaimsSet.getIssueTime());
                assertEquals(EXP, retrievedClaimsSet.getExpirationTime());
                assertEquals(JWK_SET.toPublicJWKSet().toJSONObject(),
                                retrievedClaimsSet.getJWKSet().toJSONObject());
        }

        @Test
        public void testEntityStatementParseRoutesToSubordinate()
                        throws JOSEException, ParseException, BadJOSEException {
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                SubordinateStatement signed = SubordinateStatement.sign(claimsSet, RSA_JWK);
                String jwtString = signed.getSignedJWT().serialize();

                EntityStatement parsed = EntityStatement.parse(jwtString);

                assertTrue("EntityStatement.parse should return a SubordinateStatement when iss != sub",
                                parsed instanceof SubordinateStatement);
                assertEquals(claimsSet, parsed.getClaimsSet());

                Base64URL thumbprint = parsed.verifySignature(JWK_SET);
                assertEquals(RSA_JWK.computeThumbprint(), thumbprint);
        }

        @Test
        public void testSourceEndpointRoundTrip() throws JOSEException, ParseException, BadJOSEException {
                URI sourceEndpoint = URI.create("https://int.example.com/federation_fetch");

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(ISS, SUB, IAT, EXP,
                                JWK_SET.toPublicJWKSet());
                claimsSet.setSourceEndpointURI(sourceEndpoint);

                SubordinateStatement statement = SubordinateStatement.sign(claimsSet, RSA_JWK);
                SubordinateStatement parsedStatement = SubordinateStatement.parse(statement.getSignedJWT().serialize());

                assertEquals(sourceEndpoint, parsedStatement.getClaimsSet().getSourceEndpointURI());
                assertEquals(RSA_JWK.computeThumbprint(), parsedStatement.verifySignature(JWK_SET));
        }

        @Test
        public void testParseInvalidJWTString() {
                try {
                        SubordinateStatement.parse("not-a-jwt");
                        fail();
                } catch (ParseException e) {
                        assertTrue("Expected message to start with 'Invalid entity statement: ', got: "
                                        + e.getMessage(),
                                        e.getMessage().startsWith("Invalid entity statement: "));
                }
        }
}
