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

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.common.EntityIdentifiedClaimsSet;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Entity with metadata claims set.
 */
public abstract class EntityWithMetadataClaimsSet extends EntityIdentifiedClaimsSet {


        /**
         * The metadata claim name.
         */
        public static final String METADATA_CLAIM_NAME = "metadata";


        /**
         * Creates a new entity with metadata claims set with the minimum
         * required claims.
         *
         * @param iss The issuer. Must not be {@code null}.
         * @param sub The subject. Must not be {@code null}.
         * @param iat The issue time. Must not be {@code null}.
         * @param exp The expiration time. Must not be {@code null}.
         */
        protected EntityWithMetadataClaimsSet(final Issuer iss,
                                              final Subject sub,
                                              final Date iat,
                                              final Date exp) {
                super(iss, sub, iat, Objects.requireNonNull(exp));
        }


        /**
         * Creates a new entity with metadata statement claims set from the
         * specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a
         *                        valid entity statement claims set.
         */
        protected EntityWithMetadataClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
        }


        @Override
        protected void validate()
                throws ParseException {

                // iss, sub, iat
                super.validate();

                // exp
                if (getExpirationTime() == null) {
                        throw new ParseException("Missing or invalid " + EXP_CLAIM_NAME);
                }

                // metadata
                if (getClaim(METADATA_CLAIM_NAME) != null && getJSONObjectClaim(METADATA_CLAIM_NAME) == null) {
                        throw new ParseException("Invalid " + METADATA_CLAIM_NAME);
                }
        }


        /**
         * Returns {@code true} if the claims set is expired according to the
         * {@code exp} (expiration time) claim.
         *
         * @param now The current time. Must not be {@code null}.
         *
         * @return {@code true} if the claims set is expired, else
         *         {@code false}.
         */
        public boolean isExpired(final Date now) {

                Date exp = getExpirationTime();
                return exp == null || now.after(exp);
        }


        /**
         * Returns {@code true} if the claims set is within the validity
         * window as bounded by the {@code iat} (issued-at time) and
         * {@code exp} (expiration time) claims.
         *
         * @param now The current time. Must not be {@code null}.
         *
         * @return {@code true} if the claims set is within the validity
         *         window, else {@code false}.
         */
        public boolean isWithinValidityWindow(final Date now) {

                Date iat = getIssueTime();
                return iat != null && now.after(iat) && ! isExpired(now);
        }


        /**
         * Gets the entity types from the entity metadata.
         *
         * @return The entity types, as an unmodifiable set. The
         *         {@link EntityType#FEDERATION_ENTITY federation_entity} type
         *         is always included.
         */
        public Set<EntityType> getEntityTypes() {

                Set<EntityType> entityTypes = new HashSet<>();
                entityTypes.add(EntityType.FEDERATION_ENTITY);

                JSONObject metadataJSONObject = getJSONObjectClaim(METADATA_CLAIM_NAME);
                if (metadataJSONObject != null) {
                        for (String entityTypeName: metadataJSONObject.keySet()) {
                                try {
                                        entityTypes.add(EntityType.parse(entityTypeName));
                                } catch (ParseException e) {
                                        // continue
                                }
                        }
                }

                return Collections.unmodifiableSet(entityTypes);
        }


        /**
         * Gets the metadata for the specified entity type.
         *
         * @param type The entity type. Must not be {@code null}.
         *
         * @return The metadata, {@code null} if not specified or if parsing
         *         failed.
         */
        public JSONObject getMetadata(final EntityType type) {

                JSONObject o = getJSONObjectClaim(METADATA_CLAIM_NAME);

                if (o == null) {
                        return null;
                }

                try {
                        return JSONObjectUtils.getJSONObject(o, type.getValue(), null);
                } catch (ParseException e) {
                        return null;
                }
        }


        /**
         * Gets the federation entity metadata.
         *
         * @return The federation entity metadata, {@code null} if not
         *         specified or if parsing failed.
         */
        public ReadOnlyFederationEntityMetadata getFederationEntityMetadata() {

                JSONObject jsonObject = getMetadata(EntityType.FEDERATION_ENTITY);
                if (jsonObject == null) {
                        return null;
                }

                try {
                        return FederationEntityMetadata.parse(jsonObject);
                } catch (ParseException e) {
                        return null;
                }
        }
}
