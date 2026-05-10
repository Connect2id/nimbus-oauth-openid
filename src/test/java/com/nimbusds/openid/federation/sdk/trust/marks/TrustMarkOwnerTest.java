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

package com.nimbusds.openid.federation.sdk.trust.marks;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import net.minidev.json.JSONObject;
import org.junit.Test;

import static org.junit.Assert.*;

public class TrustMarkOwnerTest {


        private static final Subject SUB = new Subject("https://tm.c2id.com");

        private static final JWKSet PRIVATE_JWK_SET;

        private static final JWKSet PUBLIC_JWK_SET;

        static {
                try {
                        RSAKey rsaJWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        PRIVATE_JWK_SET = new JWKSet(rsaJWK);
                        PUBLIC_JWK_SET = new JWKSet(rsaJWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        public void testLifeCycle() throws ParseException {

                TrustMarkOwner tmOwner = new TrustMarkOwner(SUB, PUBLIC_JWK_SET);
                assertEquals(SUB, tmOwner.getSubject());
                assertEquals(new EntityID(SUB), tmOwner.getSubjectEntityID());
                assertEquals(PUBLIC_JWK_SET, tmOwner.getJWKSet());

                JSONObject jsonObject = tmOwner.toJSONObject();
                assertEquals(SUB.getValue(), jsonObject.get("sub"));
                assertEquals(PUBLIC_JWK_SET.toJSONObject(), jsonObject.get("jwks"));
                assertEquals(2, jsonObject.size());

                tmOwner = TrustMarkOwner.parse(jsonObject);

                assertEquals(SUB, tmOwner.getSubject());
                assertEquals(new EntityID(SUB), tmOwner.getSubjectEntityID());
                assertEquals(PUBLIC_JWK_SET, tmOwner.getJWKSet());

                assertEquals(tmOwner, TrustMarkOwner.parse(jsonObject));
                assertEquals(tmOwner.hashCode(), TrustMarkOwner.parse(jsonObject).hashCode());
        }


        @Test
        public void testInequality() {

                assertNotSame(new TrustMarkOwner(new Subject("https://tm_1.c2id.com"), PUBLIC_JWK_SET), new TrustMarkOwner(new Subject("https://tm_2.c2id.com"), PUBLIC_JWK_SET));

                assertNotSame(new TrustMarkOwner(new Subject("https://tm_1.c2id.com"), PUBLIC_JWK_SET).hashCode(), new TrustMarkOwner(new Subject("https://tm_2.c2id.com"), PUBLIC_JWK_SET).hashCode());
        }


        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullSubject() {
                new TrustMarkOwner(null, PUBLIC_JWK_SET);
        }


        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullWKSet() {
                new TrustMarkOwner(SUB, null);
        }


        @Test
        public void testConstructor_rejectPublicJWKSet() {
                try {
                        new TrustMarkOwner(SUB, PRIVATE_JWK_SET);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The jwks must contain public keys only", e.getMessage());
                }
        }


        @Test
        public void testParseEmpty() {

                try {
                        TrustMarkOwner.parse(new JSONObject());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark owner: Missing JSON object member with key sub", e.getMessage());
                }
        }


        @Test
        public void testParseMissingSub() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("jwks", PUBLIC_JWK_SET.toJSONObject());

                try {
                        TrustMarkOwner.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark owner: Missing JSON object member with key sub", e.getMessage());
                }
        }


        @Test
        public void testParseMissingJWKSet() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("sub", SUB.getValue());

                try {
                        TrustMarkOwner.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark owner: Missing JSON object member with key jwks", e.getMessage());
                }
        }


        @Test
        public void testParseWithPrivateJWKSet() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("sub", SUB.getValue());
                jsonObject.put("jwks", PRIVATE_JWK_SET.toJSONObject(false));

                try {
                        TrustMarkOwner.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark owner: The jwks must contain public keys only", e.getMessage());
                }
        }
}
