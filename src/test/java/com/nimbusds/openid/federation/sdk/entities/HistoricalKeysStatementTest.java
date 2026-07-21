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
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMark;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


public class HistoricalKeysStatementTest {


        public static final RSAKey RSA_JWK;


        public static final JWKSet SIMPLE_JWK_SET;


        private static final Issuer ISS = new Issuer("https://abc-federation.c2id.com");


        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(new Date().getTime() / 1000);


        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                        SIMPLE_JWK_SET = new JWKSet(RSA_JWK);

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void roundTrip()
                throws Exception {

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT,
                                                                                                  SIMPLE_JWK_SET.toPublicJWKSet().getKeys());

                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, RSA_JWK);
                assertEquals(claimsSet, statement.getClaimsSet());

                SignedJWT signedJWT = statement.getSignedJWT();

                assertEquals(JWSAlgorithm.RS256, signedJWT.getHeader().getAlgorithm());
                assertEquals(HistoricalKeysStatement.JOSE_OBJECT_TYPE, signedJWT.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), signedJWT.getHeader().getKeyID());
                assertEquals(3, signedJWT.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJSONObject(), signedJWT.getJWTClaimsSet().toJSONObject());

                assertTrue(signedJWT.verify(new RSASSAVerifier(RSA_JWK.toRSAPublicKey())));

                assertEquals(RSA_JWK.computeThumbprint(), statement.verifySignature(SIMPLE_JWK_SET.toPublicJWKSet(),
                                                                                    FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));

                statement = HistoricalKeysStatement.parse(signedJWT.serialize());
                assertEquals(claimsSet, statement.getClaimsSet());
                assertEquals(RSA_JWK.computeThumbprint(), statement.verifySignature(SIMPLE_JWK_SET.toPublicJWKSet(),
                                                                                    FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));
        }


        @Test
        void roundTripEmpty()
                throws Exception {

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT,
                                                                                                  Collections.emptyList());
                assertTrue(claimsSet.getKeys().isEmpty());

                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, RSA_JWK);
                assertEquals(claimsSet, statement.getClaimsSet());

                SignedJWT signedJWT = statement.getSignedJWT();

                assertEquals(JWSAlgorithm.RS256, signedJWT.getHeader().getAlgorithm());
                assertEquals(HistoricalKeysStatement.JOSE_OBJECT_TYPE, signedJWT.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), signedJWT.getHeader().getKeyID());
                assertEquals(3, signedJWT.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJSONObject(), signedJWT.getJWTClaimsSet().toJSONObject());

                assertTrue(signedJWT.verify(new RSASSAVerifier(RSA_JWK.toRSAPublicKey())));

                assertEquals(RSA_JWK.computeThumbprint(), statement.verifySignature(SIMPLE_JWK_SET.toPublicJWKSet(),
                                                                                    FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));

                statement = HistoricalKeysStatement.parse(signedJWT.serialize());
                assertEquals(claimsSet, statement.getClaimsSet());
                assertEquals(RSA_JWK.computeThumbprint(), statement.verifySignature(SIMPLE_JWK_SET.toPublicJWKSet(),
                                                                                    FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));
        }


        @Test
        void verifySignatureWrongJWKSet()
                throws Exception {

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT,
                                                                                                  SIMPLE_JWK_SET.toPublicJWKSet().getKeys());
                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, RSA_JWK);

                RSAKey wrongKey = new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
                JWKSet wrongJWKSet = new JWKSet(wrongKey);

                try {
                        statement.verifySignature(wrongJWKSet.toPublicJWKSet(),
                                                  FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found",
                                     e.getMessage());
                }
        }


        @Test
        void parseInvalidJWT() {

                try {
                        HistoricalKeysStatement.parse("invalid.jwt.string");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid historical keys statement: Invalid JWS header: Invalid JSON object",
                                     e.getMessage());
                }
        }


        @Test
        void parseWrongJOSEType()
                throws Exception {

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(
                        new Issuer("https://tm.example.com"),
                        new Subject("https://rp.example.com"),
                        new TrustMarkType("https://tm.example.com/badge"),
                        IAT,
                        null);
                TrustMark trustMark = TrustMark.sign(claimsSet, RSA_JWK);

                try {
                        HistoricalKeysStatement.parse(trustMark.getSignedJWT());
                        fail();
                } catch (ParseException e) {
                        assertTrue(e.getMessage().startsWith("Invalid historical keys statement:"));
                }
        }


        @Test
        void parseNullJWT()
                throws Exception {
                assertThrows(NullPointerException.class, ()->

                        HistoricalKeysStatement.parse((SignedJWT)null));
        }


        @Test
        void verifySignatureNullJWKSet()
                throws Exception {

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT,
                                                                                                  SIMPLE_JWK_SET.toPublicJWKSet().getKeys());
                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, RSA_JWK);

                try {
                        statement.verifySignature(null, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (NullPointerException e) {
                        // expected
                }
        }


        @Test
        void signNullClaimsSet()
                throws Exception {
                assertThrows(NullPointerException.class, ()->

                        HistoricalKeysStatement.sign(null, RSA_JWK));
        }


        @Test
        void signNullSigningKey()
                throws Exception {
                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT,
                                                                                                  SIMPLE_JWK_SET.toPublicJWKSet().getKeys());
                assertThrows(NullPointerException.class, ()->
                        HistoricalKeysStatement.sign(claimsSet, null));
        }


        @Test
        void roundTripMultipleKeys()
                throws Exception {

                RSAKey key1 = new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
                RSAKey key2 = new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();

                JWKSet multiKeySet = new JWKSet(java.util.Arrays.asList(key1, key2));

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT,
                                                                                                  multiKeySet.toPublicJWKSet().getKeys());
                assertEquals(2, claimsSet.getKeys().size());

                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, key1);
                assertEquals(claimsSet, statement.getClaimsSet());

                SignedJWT signedJWT = statement.getSignedJWT();
                assertTrue(signedJWT.verify(new RSASSAVerifier(key1.toRSAPublicKey())));

                assertEquals(key1.computeThumbprint(), statement.verifySignature(multiKeySet.toPublicJWKSet(),
                                                                                 FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));

                statement = HistoricalKeysStatement.parse(signedJWT.serialize());
                assertEquals(claimsSet, statement.getClaimsSet());
                assertEquals(key1.computeThumbprint(), statement.verifySignature(multiKeySet.toPublicJWKSet(),
                                                                                 FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));
        }


        @Test
        void verifySignatureMismatchedKeyID()
                throws Exception {

                RSAKey signingKey = new RSAKeyGenerator(2048)
                        .keyID("signing-key-id")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();

                RSAKey verificationKey = new RSAKeyGenerator(2048)
                        .keyID("different-key-id")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();

                JWKSet verificationSet = new JWKSet(verificationKey);

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT,
                                                                                                  SIMPLE_JWK_SET.toPublicJWKSet().getKeys());
                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, signingKey);

                try {
                        statement.verifySignature(verificationSet.toPublicJWKSet(),
                                                  FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found",
                                     e.getMessage());
                }
        }
}