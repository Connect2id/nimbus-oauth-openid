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
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationClaimsSet;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Federation historical keys statement claims set.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.7.2.
 * </ul>
 */
public class HistoricalKeysStatementClaimsSet extends OpenIDFederationClaimsSet {


        /**
         * The keys claim name.
         */
        public static final String KEYS_CLAIM_NAME = "keys";


        /**
         * The names of the standard top-level claims.
         */
        private static final Set<String> STD_CLAIM_NAMES;


        /**
         * The names of the required top-level claims.
         */
        private static final Set<String> REQUIRED_CLAIM_NAMES;


        static {
                Set<String> stdClaimNames = new HashSet<>();
                stdClaimNames.add(ISS_CLAIM_NAME);
                stdClaimNames.add(IAT_CLAIM_NAME);
                stdClaimNames.add(KEYS_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                REQUIRED_CLAIM_NAMES = STD_CLAIM_NAMES;
        }


        /**
         * Gets the names of the standard top-level claims.
         *
         * @return The names of the standard top-level claims (read-only set).
         */
        public static Set<String> getStandardClaimNames() {

                return STD_CLAIM_NAMES;
        }


        /**
         * Gets the names of the required top-level claims.
         *
         * @return The names of the required top-level claims (read-only set).
         */
        public static Set<String> getRequiredClaimNames() {

                return REQUIRED_CLAIM_NAMES;
        }


        /**
         * Creates a new historical keys statement claims set.
         *
         * @param iss  The issuer. Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param keys The keys. Must not be {@code null}.
         */
        public HistoricalKeysStatementClaimsSet(final EntityID iss,
                                                final Date iat,
                                                final List<JWK> keys) {

                this(iss.toIssuer(), iat, keys);
        }


        /**
         * Creates a new historical keys statement claims set.
         *
         * @param iss  The issuer. Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param keys The keys. Must not be {@code null}.
         */
        public HistoricalKeysStatementClaimsSet(final Issuer iss,
                                                final Date iat,
                                                final List<JWK> keys) {

                super(iat, null);
                setIssuer(iss);

                CollectionUtils.ensureNonNullItems(keys);

                JSONArray keysArray = new JSONArray();
                for (JWK key: keys) {
                        if (key.isPrivate()) {
                                throw new IllegalArgumentException("The keys must contain public keys only");
                        }
                        keysArray.add(key.toJSONObject());
                }
                setClaim(KEYS_CLAIM_NAME, keysArray);
        }


        /**
         * Creates a new historical keys statement claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid resolve statement
         *                        claims set.
         */
        public HistoricalKeysStatementClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iat
                super.validate();

                // iss
                if (getIssuer() == null) {
                        throw new ParseException("Missing or invalid " + ISS_CLAIM_NAME);
                }

                // keys
                if (getKeys() == null) {
                        throw new ParseException("Missing or invalid " + KEYS_CLAIM_NAME);
                }
        }


        /**
         * Gets the keys. Corresponds to the {@code keys} claim.
         *
         * @return The keys, {@code null} if parsing failed.
         */
        public List<JWK> getKeys() {

                JSONArray jsonArray = getJSONArrayClaim(KEYS_CLAIM_NAME);
                if (jsonArray == null) {
                        return null;
                }
                List<JSONObject> objects;
                try {
                        objects = JSONArrayUtils.toJSONObjectList(jsonArray);
                } catch (ParseException e) {
                        return null;
                }
                List<JWK> keys = new ArrayList<>();
                for (JSONObject o: objects) {
                        JWK key;
                        try {
                                key = JWK.parse(o);
                        } catch (java.text.ParseException e) {
                                return null;
                        }
                        if (key.isPrivate()) {
                                throw new IllegalArgumentException("The keys must contain public keys only");
                        }
                        keys.add(key);
                }
                return Collections.unmodifiableList(keys);
        }


        /**
         * Gets a JWK set representation of this historical keys statement claims set.
         *
         * @return The JWK set, {@code null} if parsing failed.
         */
        public JWKSet toJWKSet() {

                List<JWK> keys = getKeys();
                if (keys == null) {
                        return null;
                }

                Map<String, Object> customParams = new HashMap<>();
                for (Map.Entry<String, Object> claim: claims.entrySet()) {
                        if (KEYS_CLAIM_NAME.equals(claim.getKey())) {
                                continue; // skip
                        }
                        customParams.put(claim.getKey(), claim.getValue());
                }
                return new JWKSet(keys, customParams);
        }
}
