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

package com.nimbusds.openid.federation.sdk.policy.constraints;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import net.jcip.annotations.Immutable;

import java.util.*;


/**
 * Allowed entity types.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.2.3.
 * </ul>
 */
@Immutable
public final class AllowedEntityTypes {


        /**
         * Any entity types allowed.
         */
        public static final AllowedEntityTypes ANY = new AllowedEntityTypes(null);


        /**
         * The entity types.
         */
        private final Set<EntityType> entityTypes;


        /**
         * Creates a new allowed entity types instance.
         *
         * @param entityTypes The allowed entity types, {@code null} for any, empty set for none,
         *                    save for the {@link EntityType#FEDERATION_ENTITY federation_entity}
         *                    type. The {@link EntityType#FEDERATION_ENTITY federation_entity} must
         *                    not be included.
         */
        public AllowedEntityTypes(final Set<EntityType> entityTypes) {
                if (CollectionUtils.contains(entityTypes, EntityType.FEDERATION_ENTITY)) {
                        throw new IllegalArgumentException("The " + EntityType.FEDERATION_ENTITY + " must not be included");
                }
                this.entityTypes = entityTypes;
        }


        /**
         * Returns {@code true} if any entity types are allowed.
         *
         * @return {@code true} if any entity types are allowed.
         */
        public boolean allowsAny() {
                return entityTypes == null;
        }


        /**
         * Returns {@code true} if no entity types, save for
         * {@link EntityType#FEDERATION_ENTITY federation_entity}, are allowed.
         *
         * @return {@code true} if no entity types are allowed.
         */
        public boolean allowsNone() {
                return entityTypes != null && entityTypes.isEmpty();
        }


        /**
         * Returns the allowed entity types.
         *
         * @return The allowed entity types, {@code null} for any, empty set for none, save for
         * {@link EntityType#FEDERATION_ENTITY federation_entity}.
         */
        public Set<EntityType> getEntityTypes() {
                return entityTypes;
        }


        /**
         * Returns the allowed entity types as a string list.
         *
         * @return The allowed entity types as a string list, {@code null} for any, empty list for
         * none, save for {@link EntityType#FEDERATION_ENTITY federation_entity}.
         */
        public List<String> toStringList() {
                if (allowsAny()) {
                        return null;
                }
                return Identifier.toStringList(entityTypes);
        }


        /**
         * Returns {@code true} if the specified entity type is allowed.
         *
         * @param entityType The entity type. Must not be {@code null}.
         *
         * @return {@code true} if the entity type is allowed, else {@code false}.
         */
        public boolean isAllowed(final EntityType entityType) {
                return allowsAny() || EntityType.FEDERATION_ENTITY.equals(entityType) || entityTypes.contains(entityType);
        }


        /**
         * Returns {@code true} if the specified entity types are allowed.
         *
         * @param entityTypes The entity types. Must not be {@code null}.
         *
         * @return {@code true} if the entity types are allowed, else {@code false}.
         */
        public boolean areAllowed(final Collection<EntityType> entityTypes) {
                for (EntityType entityType: entityTypes) {
                        if (!isAllowed(entityType)) {
                                return false;
                        }
                }
                return true;
        }


        @Override
        public String toString() {
                if (allowsAny()) {
                        return "null";
                }
                return entityTypes.toString();
        }


        @Override
        public boolean equals(Object o) {
                if (this == o) {
                        return true;
                }
                if (!(o instanceof AllowedEntityTypes)) {
                        return false;
                }
                AllowedEntityTypes that = (AllowedEntityTypes)o;
                return Objects.equals(getEntityTypes(), that.getEntityTypes());
        }


        @Override
        public int hashCode() {
                return Objects.hash(getEntityTypes());
        }


        /**
         * Parses an allowed entity types instance.
         *
         * @param values The string values, {@code null} if not specified.
         *
         * @return The allowed entity types instance.
         *
         * @throws ParseException If parsing failed.
         */
        public static AllowedEntityTypes parse(final List<String> values)
                throws ParseException {

                if (values == null) {
                        return ANY;
                }

                Set<EntityType> types = new HashSet<>();

                for (String v: values) {
                        types.add(EntityType.parse(v));
                }

                try {
                        return new AllowedEntityTypes(types);
                } catch (IllegalArgumentException e) {
                        throw new ParseException(e.getMessage(), e);
                }
        }
}
