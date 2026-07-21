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
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;


class TrustMarkUtilsTest {


        private static final RSAKey TM_SIGNING_JWK;


        private static final EntityID TM1_ISSUER_ID = new EntityID("https://tm1.example.com");


        private static final EntityID TM2_ISSUER_ID = new EntityID("https://tm2.example.com");


        private static final EntityID SUBJECT_ID = new EntityID("https://rp.example.com");


        private static final TrustMarkType TYPE_1 = new TrustMarkType("https://tm.example.com/badge-1");


        private static final TrustMarkType TYPE_2 = new TrustMarkType("https://tm.example.com/badge-2");


        private static final TrustMark TM_1;


        private static final TrustMark TM_2;


        static {
                try {
                        TM_SIGNING_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("tm1")
                                .generate();

                        TM_1 = signedTrustMark(TM1_ISSUER_ID, SUBJECT_ID, TM_SIGNING_JWK, -10, null, TYPE_1);
                        TM_2 = signedTrustMark(TM2_ISSUER_ID, SUBJECT_ID, TM_SIGNING_JWK, -10, null, TYPE_2);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static TrustMark signedTrustMark(final EntityID issuerID,
                                                 final EntityID subjectID,
                                                 final RSAKey signingJWK,
                                                 final long iatOffsetSeconds,
                                                 final Long expOffsetSeconds,
                                                 final TrustMarkType type)
                throws JOSEException {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS + iatOffsetSeconds);
                Date exp = expOffsetSeconds != null
                        ? DateUtils.fromSecondsSinceEpoch(nowTS + expOffsetSeconds)
                        : null;

                TrustMarkClaimsSet claims = new TrustMarkClaimsSet(
                        new Issuer(issuerID.getValue()),
                        new Subject(subjectID.getValue()),
                        type,
                        iat,
                        exp);

                return TrustMark.sign(claims, signingJWK);
        }


        private static ClaimsSet mockClaimsSetWithTrustMarks(final JSONArray trustMarks) {

                ClaimsSet claimsSet = mock(ClaimsSet.class);
                when(claimsSet.getJSONArrayClaim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME))
                        .thenReturn(trustMarks);
                return claimsSet;
        }


        private static JSONArray trustMarksArray(final TrustMark... trustMarks) {

                JSONArray array = new JSONArray();
                for (TrustMark trustMark: trustMarks) {
                        array.add(new TrustMarkEntry(trustMark).toJSONObject());
                }
                return array;
        }


        @Test
        void getTrustMarkJSONObjectsNoClaim() {

                ClaimsSet claimsSet = mock(ClaimsSet.class);
                when(claimsSet.getJSONArrayClaim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME))
                        .thenReturn(null);

                assertNull(TrustMarkUtils.getTrustMarkJSONObjects(claimsSet));
        }


        @Test
        void getTrustMarkJSONObjectsInvalidArray() {

                JSONArray invalid = new JSONArray();
                invalid.add("not-an-object");

                assertNull(TrustMarkUtils.getTrustMarkJSONObjects(mockClaimsSetWithTrustMarks(invalid)));
        }


        @Test
        void getTrustMarkEntriesEmptyArray() {

                assertNull(TrustMarkUtils.getTrustMarkEntries(mockClaimsSetWithTrustMarks(new JSONArray())));
        }


        @Test
        void getTrustMarkEntriesSkipsInvalidEntries() {

                JSONObject valid = new TrustMarkEntry(TM_1).toJSONObject();

                JSONObject invalid = new JSONObject();
                invalid.put("trust_mark_type", TYPE_2.getValue());
                invalid.put("trust_mark", "not-a-jwt");

                JSONArray array = new JSONArray();
                array.add(valid);
                array.add(invalid);
                array.add(null);

                List<TrustMarkEntry> entries = TrustMarkUtils.getTrustMarkEntries(mockClaimsSetWithTrustMarks(array));
                assertEquals(1, entries.size());
                assertEquals(TM_1.getSignedJWT().serialize(),
                             entries.get(0).getTrustMark().getSignedJWT().serialize());
        }


        @Test
        void getTrustMarkTypesSkipsInvalidTypes() {

                JSONObject valid = new TrustMarkEntry(TM_1).toJSONObject();

                JSONObject missingType = new JSONObject();
                missingType.put("trust_mark", TM_2.getSignedJWT().serialize());

                JSONArray array = new JSONArray();
                array.add(valid);
                array.add(missingType);

                List<TrustMarkType> types = TrustMarkUtils.getTrustMarkTypes(mockClaimsSetWithTrustMarks(array));
                assertEquals(Collections.singletonList(TYPE_1), types);
        }


        @Test
        void getTrustMarkTypesNoClaim() {

                ClaimsSet claimsSet = mock(ClaimsSet.class);
                when(claimsSet.getJSONArrayClaim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME))
                        .thenReturn(null);

                assertTrue(TrustMarkUtils.getTrustMarkTypes(claimsSet).isEmpty());
        }


        @Test
        void getTrustMarkByType() {

                ClaimsSet claimsSet = mockClaimsSetWithTrustMarks(trustMarksArray(TM_1, TM_2));

                assertEquals(TM_1.getSignedJWT().serialize(),
                             TrustMarkUtils.getTrustMarkByType(claimsSet, TYPE_1).getSignedJWT().serialize());
                assertNull(TrustMarkUtils.getTrustMarkByType(claimsSet, new TrustMarkType("unknown")));
        }


        @Test
        void getTrustMarksByType() {

                ClaimsSet claimsSet = mockClaimsSetWithTrustMarks(trustMarksArray(TM_1, TM_2));

                List<TrustMark> marks = TrustMarkUtils.getTrustMarksByType(claimsSet, TYPE_1);
                assertEquals(1, marks.size());
                assertEquals(TM_1.getSignedJWT().serialize(), marks.get(0).getSignedJWT().serialize());

                assertTrue(TrustMarkUtils.getTrustMarksByType(claimsSet, new TrustMarkType("unknown")).isEmpty());

                ClaimsSet emptyClaimsSet = mock(ClaimsSet.class);
                when(emptyClaimsSet.getJSONArrayClaim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME))
                        .thenReturn(null);
                assertTrue(TrustMarkUtils.getTrustMarksByType(emptyClaimsSet, TYPE_1).isEmpty());
        }


        @Test
        void getTrustMarksByTypeSkipsInvalidEntries() {

                JSONObject valid = new TrustMarkEntry(TM_1).toJSONObject();

                JSONObject wrongType = new TrustMarkEntry(TM_2).toJSONObject();
                wrongType.put("trust_mark_type", TYPE_1.getValue());

                JSONArray array = new JSONArray();
                array.add(valid);
                array.add(wrongType);

                List<TrustMark> marks = TrustMarkUtils.getTrustMarksByType(
                        mockClaimsSetWithTrustMarks(array),
                        TYPE_1);
                assertEquals(1, marks.size());
                assertEquals(TM_1.getSignedJWT().serialize(), marks.get(0).getSignedJWT().serialize());
        }


        @Test
        void getTrustMarksByTypeNullType() {

                try {
                        TrustMarkUtils.getTrustMarksByType(mock(ClaimsSet.class), null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }
}
