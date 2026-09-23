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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateRecordTest {


        private static final EntityID ID = new EntityID("https://op.example.com");


        @Test
        void minimal()
                throws Exception {

                SubordinateRecord entry = new SubordinateRecord(ID);
                assertEquals(ID, entry.getID());
                assertNull(entry.getSubordinateStatement());
                assertNull(entry.getRegistrationTime());
                assertNull(entry.getUpdateTime());
                assertTrue(entry.getAdditionalClaims().isEmpty());

                JSONObject jsonObject = entry.toJSONObject();
                assertEquals(ID.getValue(), jsonObject.get("id"));
                assertEquals(1, jsonObject.size());

                entry = SubordinateRecord.parse(jsonObject);
                assertEquals(ID, entry.getID());
                assertNull(entry.getSubordinateStatement());
                assertNull(entry.getRegistrationTime());
                assertNull(entry.getUpdateTime());
                assertTrue(entry.getAdditionalClaims().isEmpty());
        }


        @Test
        void allClaims()
                throws Exception {

                SubordinateStatement ss =
                        SubordinateStatementSuccessResponseTest.createSignedSubordinateStatement();

                Date registered = DateUtils.fromSecondsSinceEpoch(1_600_000_000L);
                Date updated = DateUtils.fromSecondsSinceEpoch(1_600_003_600L);

                JSONArray trustMarks = new JSONArray();
                trustMarks.add("eyJhbGciOi...");
                JSONObject additionalClaims = new JSONObject();
                additionalClaims.put("trust_marks", trustMarks);

                SubordinateRecord entry =
                        new SubordinateRecord(ID, ss, registered, updated, additionalClaims);

                assertEquals(ID, entry.getID());
                assertEquals(ss, entry.getSubordinateStatement());
                assertEquals(registered, entry.getRegistrationTime());
                assertEquals(updated, entry.getUpdateTime());
                assertEquals(trustMarks, entry.getAdditionalClaims().get("trust_marks"));

                JSONObject jsonObject = entry.toJSONObject();
                assertEquals(ID.getValue(), jsonObject.get("id"));

                assertEquals(ss.getSignedJWT().serialize(),
                        jsonObject.get("subordinate_statement"));

                assertEquals(1_600_000_000L, jsonObject.get("registered"));
                assertEquals(1_600_003_600L, jsonObject.get("updated"));
                assertEquals(trustMarks, jsonObject.get("trust_marks"));
                assertEquals(5, jsonObject.size());

                entry = SubordinateRecord.parse(jsonObject);
                assertEquals(ID, entry.getID());

                assertEquals(ss.getSignedJWT().serialize(),
                        entry.getSubordinateStatement().getSignedJWT().getParsedString());
                        
                assertEquals(registered, entry.getRegistrationTime());
                assertEquals(updated, entry.getUpdateTime());
                assertEquals(trustMarks, entry.getAdditionalClaims().get("trust_marks"));
                assertEquals(1, entry.getAdditionalClaims().size());
        }


        @Test
        void rejectNullID() {

                try {
                        new SubordinateRecord(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void parseMissingID() {

                try {
                        SubordinateRecord.parse(new JSONObject());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key id", e.getMessage());
                }
        }
}
