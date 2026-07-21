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

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import net.minidev.json.JSONArray;
import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


public class HistoricalKeysStatementClaimsSetTest {


        public static final Date IAT = DateUtils.fromSecondsSinceEpoch(new Date().getTime() / 1000);


        @Test
        void constructorWithEntityID()
                throws Exception {

                EntityID entityID = new EntityID("https://example.com");

                RSAKey publicKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate()
                        .toPublicJWK();

                List<JWK> keys = Collections.singletonList(publicKey);

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(entityID, IAT, keys);

                assertEquals(entityID.toIssuer(), claimsSet.getIssuer());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertEquals(1, claimsSet.getKeys().size());
                assertEquals(publicKey.getKeyID(), claimsSet.getKeys().get(0).getKeyID());
        }


        @Test
        void constructor()
                throws Exception {

                Issuer issuer = new Issuer("https://example.com");

                RSAKey publicKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate()
                        .toPublicJWK();

                List<JWK> keys = Collections.singletonList(publicKey);

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(issuer, IAT, keys);

                assertEquals(issuer, claimsSet.getIssuer());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertEquals(1, claimsSet.getKeys().size());
                assertEquals(publicKey.getKeyID(), claimsSet.getKeys().get(0).getKeyID());
        }


        @Test
        void constructorRejectsPrivateKeys()
                throws Exception {

                Issuer issuer = new Issuer("https://example.com");
                Date iat = new Date();

                RSAKey privateKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();

                List<JWK> keys = Collections.singletonList(privateKey);

                try {
                        new HistoricalKeysStatementClaimsSet(issuer, iat, keys);
                        fail("Expected IllegalArgumentException");
                } catch (IllegalArgumentException e) {
                        assertEquals("The keys must contain public keys only", e.getMessage());
                }
        }


        @Test
        void constructorFromJWTClaimsSet()
                throws Exception {

                RSAKey publicKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate()
                        .toPublicJWK();

                JSONArray keysArray = new JSONArray();
                keysArray.add(publicKey.toJSONObject());

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .issuer("https://example.com")
                        .issueTime(new Date())
                        .claim("keys", keysArray)
                        .build();

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(jwtClaimsSet);

                assertEquals("https://example.com", claimsSet.getIssuer().getValue());
                assertNotNull(claimsSet.getIssueTime());
                assertEquals(1, claimsSet.getKeys().size());
                assertEquals(publicKey.getKeyID(), claimsSet.getKeys().get(0).getKeyID());
        }


        @Test
        void constructorFromJWTClaimsSetMissingIssuer()
                throws Exception {

                RSAKey publicKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate()
                        .toPublicJWK();

                JSONArray keysArray = new JSONArray();
                keysArray.add(publicKey.toJSONObject());

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .issueTime(IAT)
                        .claim("keys", keysArray)
                        .build();

                try {
                        new HistoricalKeysStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iss", e.getMessage());
                }
        }


        @Test
        void constructorFromJWTClaimsSetMissingIat()
                throws Exception {

                RSAKey publicKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate()
                        .toPublicJWK();

                JSONArray keysArray = new JSONArray();
                keysArray.add(publicKey.toJSONObject());

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .issuer("https://example.com")
                        .claim("keys", keysArray)
                        .build();

                try {
                        new HistoricalKeysStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }


        @Test
        void constructorFromJWTClaimsSetMissingKeys() {

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .issuer("https://example.com")
                        .issueTime(IAT)
                        .build();

                try {
                        new HistoricalKeysStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid keys", e.getMessage());
                }
        }


        @Test
        void getKeysReturnsUnmodifiableList()
                throws Exception {

                Issuer issuer = new Issuer("https://example.com");
                Date iat = new Date();

                RSAKey publicKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate()
                        .toPublicJWK();

                List<JWK> keys = new ArrayList<>();
                keys.add(publicKey);

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(issuer, iat, keys);

                List<JWK> returnedKeys = claimsSet.getKeys();

                try {
                        returnedKeys.add(publicKey);
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void toJWKSet()
                throws Exception {

                Issuer issuer = new Issuer("https://example.com");
                Date iat = new Date();

                RSAKey publicKey = new RSAKeyGenerator(2048)
                        .keyID("key-1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate()
                        .toPublicJWK();

                List<JWK> keys = Collections.singletonList(publicKey);

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(issuer, iat, keys);

                JWKSet jwkSet = claimsSet.toJWKSet();

                assertNotNull(jwkSet);
                assertEquals(1, jwkSet.getKeys().size());
                assertEquals(publicKey.getKeyID(), jwkSet.getKeys().get(0).getKeyID());
                assertEquals(issuer.getValue(), jwkSet.getAdditionalMembers().get("iss"));
                assertNotNull(jwkSet.getAdditionalMembers().get("iat"));
        }


        @Test
        void getStandardClaimNames() {

                Set<String> standardClaimNames = HistoricalKeysStatementClaimsSet.getStandardClaimNames();

                assertEquals(3, standardClaimNames.size());
                assertTrue(standardClaimNames.contains("iss"));
                assertTrue(standardClaimNames.contains("iat"));
                assertTrue(standardClaimNames.contains("keys"));
        }


        @Test
        void getRequiredClaimNames() {

                Set<String> requiredClaimNames = HistoricalKeysStatementClaimsSet.getRequiredClaimNames();

                assertEquals(3, requiredClaimNames.size());
                assertTrue(requiredClaimNames.contains("iss"));
                assertTrue(requiredClaimNames.contains("iat"));
                assertTrue(requiredClaimNames.contains("keys"));
        }
}