/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2024, Connect2id Ltd and contributors.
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


import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.MapUtils;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Entity statement claims set.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 3.1.1.
 * </ul>
 */
public abstract class EntityStatementClaimsSet extends EntityWithMetadataClaimsSet {


        /**
         * The JWK set claim name.
         */
        public static final String JWKS_CLAIM_NAME = "jwks";


        /**
         * The critical claim name.
         */
        public static final String CRIT_CLAIM_NAME = "crit";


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
                stdClaimNames.add(SUB_CLAIM_NAME);
                stdClaimNames.add(IAT_CLAIM_NAME);
                stdClaimNames.add(EXP_CLAIM_NAME);
                stdClaimNames.add(JWKS_CLAIM_NAME);
                stdClaimNames.add(METADATA_CLAIM_NAME);
                stdClaimNames.add(CRIT_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                Set<String> requiredClaimNames = new HashSet<>();
                requiredClaimNames.add(ISS_CLAIM_NAME);
                requiredClaimNames.add(SUB_CLAIM_NAME);
                requiredClaimNames.add(IAT_CLAIM_NAME);
                requiredClaimNames.add(EXP_CLAIM_NAME);
                REQUIRED_CLAIM_NAMES = Collections.unmodifiableSet(requiredClaimNames);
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
         * Creates a new entity statement claims set with the minimum required claims.
         *
         * @param iss  The issuer. Must not be {@code null}.
         * @param sub  The subject. Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param exp  The expiration time. Must not be {@code null}.
         * @param jwks The JWK set, {@code null} if not specified.
         */
        protected EntityStatementClaimsSet(final Issuer iss,
                                           final Subject sub,
                                           final Date iat,
                                           final Date exp,
                                           final JWKSet jwks) {
                super(iss, sub, iat, exp);

                if (jwks != null) {
                        if (jwks.containsNonPublicKeys()) {
                                throw new IllegalArgumentException("The jwks must contain public keys only");
                        }
                        setClaim(JWKS_CLAIM_NAME, jwks.toJSONObject());
                }
        }


        /**
         * Creates a new entity statement claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid entity statement
         *                        claims set.
         */
        protected EntityStatementClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iss, sub, iat, exp, metadata
                super.validate();

                // jwks
                JWKSet jwks = getJWKSet();

                if (jwks == null && getClaim(JWKS_CLAIM_NAME) != null) {
                        throw new ParseException("Invalid " + JWKS_CLAIM_NAME);
                }

                if (jwks != null) {
                        if (jwks.isEmpty()) {
                                throw new ParseException("The jwks must not be empty");
                        }
                        if (jwks.containsNonPublicKeys()) {
                                throw new ParseException("The jwks must contain public keys only");
                        }
                }

                // crit
                if (getClaim(CRIT_CLAIM_NAME) != null && getCriticalExtensionClaims() == null) {
                        throw new ParseException("Invalid " + CRIT_CLAIM_NAME);
                }
        }


        /**
         * Gets the entity public JWK set. Corresponds to the {@code jwks} claim.
         *
         * @return The entity public JWK set, {@code null} if not specified.
         */
        public JWKSet getJWKSet() {

                JSONObject jwkSetJSONObject = getJSONObjectClaim(JWKS_CLAIM_NAME);
                if (jwkSetJSONObject == null) {
                        return null;
                }
                try {
                        return JWKSet.parse(jwkSetJSONObject);
                } catch (java.text.ParseException e) {
                        return null;
                }
        }


        /**
         * Returns {@code true} if metadata is present. Corresponds to the {@code metadata} claim.
         *
         * @return {@code true} if metadata is present, else {@code false}.
         */
        public boolean hasMetadata() {

                JSONObject metadataObject = getJSONObjectClaim(METADATA_CLAIM_NAME);

                return !MapUtils.isEmpty(metadataObject);
        }


        /**
         * Sets the metadata for the specified entity type.
         *
         * @param type     The entity type. Must not be {@code null}.
         * @param metadata The metadata, {@code null} if not specified.
         */
        public void setMetadata(final EntityType type, final JSONObject metadata) {

                JSONObject metadataJSONObject = getJSONObjectClaim(METADATA_CLAIM_NAME);

                if (metadataJSONObject == null) {
                        if (metadata == null) {
                                return; // nothing to clear
                        }
                        metadataJSONObject = new JSONObject();
                }

                if (metadata != null) {
                        metadataJSONObject.put(type.getValue(), metadata);
                } else {
                        metadataJSONObject.remove(type.getValue());
                }

                setClaim(METADATA_CLAIM_NAME, metadataJSONObject);
        }


        /**
         * Gets the names of the critical extension claims. Corresponds to the {@code crit} claim.
         *
         * @return The names of the critical extension claims, {@code null} if none or if parsing
         * failed.
         */
        public Set<String> getCriticalExtensionClaims() {

                return getStringSetClaim(CRIT_CLAIM_NAME);
        }


        /**
         * Sets the names of the critical extension claims. Corresponds to the {@code crit} claim.
         *
         * @param claimNames The names of the critical extension claims, {@code null} if not none.
         */
        public void setCriticalExtensionClaims(final Set<String> claimNames) {

                // Empty JSON array [] prohibited
                if (CollectionUtils.isNotEmpty(claimNames)) {
                        setClaim(CRIT_CLAIM_NAME, new LinkedList<>(claimNames));
                } else {
                        setClaim(CRIT_CLAIM_NAME, null);
                }
        }
}
