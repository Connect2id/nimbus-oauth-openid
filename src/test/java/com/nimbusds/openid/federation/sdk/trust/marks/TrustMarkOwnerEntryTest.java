/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026 Connect2id Ltd and contributors.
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
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkOwnerEntryTest {


        private static final TrustMarkType TYPE = new TrustMarkType("https://tm.example.com/type");


        private static final Subject SUB = new Subject("https://tm.example.com");


        private static final JWKSet PUBLIC_JWK_SET;


        static {
                try {
                        RSAKey rsaJWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        PUBLIC_JWK_SET = new JWKSet(rsaJWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void constructorAndAccessors() {

                TrustMarkOwner owner = new TrustMarkOwner(SUB, PUBLIC_JWK_SET);

                TrustMarkOwnerEntry entry = new TrustMarkOwnerEntry(TYPE, owner);

                assertEquals(TYPE, entry.getType());
                assertEquals(TYPE, entry.getKey());

                assertEquals(owner, entry.getOwner());
                assertEquals(owner, entry.getValue());

                try {
                        entry.setValue(owner);
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void parse()
                throws Exception {

                TrustMarkOwner owner = new TrustMarkOwner(SUB, PUBLIC_JWK_SET);

                JSONObject jsonObject = new JSONObject();
                jsonObject.put(TYPE.getValue(), owner.toJSONObject());

                Map.Entry<String, Object> jsonObjectEntry = jsonObject.entrySet().iterator().next();

                TrustMarkOwnerEntry entry = TrustMarkOwnerEntry.parse(jsonObjectEntry);

                assertEquals(TYPE, entry.getType());
                assertEquals(owner, entry.getOwner());
        }


        @Test
        void constructorRejectNullType() {

                TrustMarkOwner owner = new TrustMarkOwner(SUB, PUBLIC_JWK_SET);

                assertThrows(NullPointerException.class, () -> {
                        new TrustMarkOwnerEntry(null, owner);
                });
        }


        @Test
        void constructorRejectNullOwner() {

                assertThrows(NullPointerException.class, () -> {
                        new TrustMarkOwnerEntry(TYPE, null);
                });
        }


        @Test
        void parseRejectInvalidOwnerJSONObject() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put(TYPE.getValue(), new JSONObject());

                Map.Entry<String, Object> jsonObjectEntry = jsonObject.entrySet().iterator().next();

                try {
                        TrustMarkOwnerEntry.parse(jsonObjectEntry);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark owner: Missing JSON object member with key sub", e.getMessage());
                }
        }
}