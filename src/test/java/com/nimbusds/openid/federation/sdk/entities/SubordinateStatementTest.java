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

import java.util.Date;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.jwk.RSAKey;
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

}
