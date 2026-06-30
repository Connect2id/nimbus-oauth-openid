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

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationClaimsSet;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;

import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.Objects;

/**
 * Trust mark utilities.
 */
public final class TrustMarkUtils {

        /**
         * Gets the trust marks as JSON objects from the specified claims set. The trust
         * marks are obtained from the {@code trust_marks} claim. Illegal trust mark
         * JSON objects are silently skipped.
         *
         * @param claimsSet The claims set. Must not be {@code null}.
         *
         * @return The trust marks as JSON objects, {@code null} if not specified or
         *         parsing failed.
         */
        public static List<JSONObject> getTrustMarkJSONObjects(final ClaimsSet claimsSet) {

                JSONArray array = claimsSet.getJSONArrayClaim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME);
                if (array == null) {
                        return null;
                }

                try {
                        return JSONArrayUtils.toJSONObjectList(array);
                } catch (ParseException e) {
                        return null;
                }
        }

        /**
         * Gets the trust marks as entries from the specified claims set. The trust
         * marks are obtained from the {@code trust_marks} claim. Illegal trust mark
         * entries are silently skipped.
         *
         * @param claimsSet The claims set. Must not be {@code null}.
         *
         * @return The trust marks as entries, {@code null} if not specified or parsing
         *         failed.
         */
        public static List<TrustMarkEntry> getTrustMarkEntries(final ClaimsSet claimsSet) {

                List<JSONObject> trustMarkJSONObjects = getTrustMarkJSONObjects(claimsSet);
                if (CollectionUtils.isEmpty(trustMarkJSONObjects)) {
                        return null;
                }

                List<TrustMarkEntry> trustMarkEntries = new LinkedList<>();
                for (JSONObject o : trustMarkJSONObjects) {
                        TrustMarkEntry en;
                        try {
                                en = TrustMarkEntry.parse(o);
                        } catch (ParseException e) {
                                // Ignore and continue
                                continue;
                        }
                        trustMarkEntries.add(en);
                }
                return trustMarkEntries;
        }

        /**
         * Gets the trust mark types from the specified claims set. The types are
         * obtained from the {@code trust_marks} claim. Illegal trust marks are silently
         * skipped.
         *
         * @param claimsSet The claims set. Must not be {@code null}.
         *
         * @return The trust mark types, empty list if none found.
         */
        public static List<TrustMarkType> getTrustMarkTypes(final ClaimsSet claimsSet) {

                List<JSONObject> jsonObjects = getTrustMarkJSONObjects(claimsSet);
                if (CollectionUtils.isEmpty(jsonObjects)) {
                        return Collections.emptyList();
                }

                List<TrustMarkType> types = new LinkedList<>();
                for (JSONObject o : jsonObjects) {
                        try {
                                String tmTypeString = JSONObjectUtils.getString(o,
                                                TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME);
                                types.add(TrustMarkType.parse(tmTypeString));
                        } catch (ParseException e) {
                                // Ignore and continue
                        }
                }
                return Collections.unmodifiableList(types);
        }

        /**
         * Gets the trust mark types from the specified claims set. The types are
         * obtained from the {@code trust_marks} claim. Illegal trust marks are silently
         * skipped.
         *
         * @param claimsSet The claims set. Must not be {@code null}.
         * @param type      The trust mark type. Must not be {@code null}.
         *
         * @return The trust mark types, empty list if none found.
         */
        public static TrustMark getTrustMarkByType(final ClaimsSet claimsSet, final TrustMarkType type) {

                List<JSONObject> jsonObjects = getTrustMarkJSONObjects(claimsSet);

                if (jsonObjects == null) {
                        return null;
                }

                for (JSONObject o : jsonObjects) {
                        if (o != null && type.getValue().equals(o.get(TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME))) {
                                TrustMarkEntry entry;
                                try {
                                        entry = TrustMarkEntry.parse(o);
                                } catch (ParseException e) {
                                        return null;
                                }
                                if (!type.equals(entry.getType())) {
                                        return null; // types don't match
                                }
                                return entry.getTrustMark();
                        }
                }
                return null;
        }

        /**
         * Gets the trust marks with the specified type from the specified claims set.
         * The trust marks are obtained from the {@code trust_marks} claim. Illegal
         * trust mark entries are silently skipped.
         *
         * @param claimsSet The claims set. Must not be {@code null}.
         * @param type      The trust mark type. Must not be {@code null}.
         *
         * @return The trust marks with the specified type, empty list if none found.
         */
        public static List<TrustMark> getTrustMarksByType(final ClaimsSet claimsSet, final TrustMarkType type) {

                Objects.requireNonNull(type);
                List<JSONObject> jsonObjects = getTrustMarkJSONObjects(claimsSet);

                if (CollectionUtils.isEmpty(jsonObjects)) {
                        return Collections.emptyList();
                }

                List<TrustMark> trustMarks = new LinkedList<>();

                for (JSONObject trustMark : jsonObjects) {

                        if (trustMark == null || !type.getValue()
                                        .equals(trustMark.get(TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME))) {
                                continue;
                        }

                        TrustMarkEntry entry;

                        try {
                                entry = TrustMarkEntry.parse(trustMark);
                        } catch (ParseException e) {
                                continue;
                        }

                        trustMarks.add(entry.getTrustMark());
                }

                return Collections.unmodifiableList(trustMarks);
        }

        private TrustMarkUtils() {
        }
}
