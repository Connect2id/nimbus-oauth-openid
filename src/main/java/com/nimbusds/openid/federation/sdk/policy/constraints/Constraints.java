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
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.oauth2.sdk.util.MapUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONAware;
import net.minidev.json.JSONObject;

import java.util.Objects;


/**
 * Constraints.
 * <p>Example JSON object:
 * <pre>
 * {
 *   "max_path_length"    : 2,
 *   "naming_constraints" : {
 *   	"permitted" : [ "https://example.com" ],
 *   	"excluded"  : [ "https://east.example.com" ]
 *   },
 *   "allowed_entity_types" : [ "openid_provider", "openid_relying_party" ]
 * }
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.2.
 *     <li>RFC 5280, section 4.2.1.10.
 * </ul>
 */
@Immutable
public final class Constraints implements JSONAware {


        /**
         * None instance.
         */
        public static final Constraints NONE = new Constraints();


        /**
         * The max path length, -1 if not specified.
         */
        private final int maxPathLength;


        /**
         * The naming constraints.
         */
        private final NamingConstraints namingConstraints;


        /**
         * The allowed entity types.
         */
        private final AllowedEntityTypes allowedEntityTypes;


        /**
         * Creates a new no constraints instance.
         *
         * @see #NONE
         */
        public Constraints() {
                this(-1, null, AllowedEntityTypes.ANY);
        }


        /**
         * Creates a new constraints instance.
         *
         * @param maxPathLength The maximum allowed number of intermediate entities between this and
         *                      the trust chain subject, -1 if not specified.
         */
        public Constraints(final int maxPathLength) {
                this(maxPathLength, null, null);
        }


        /**
         * Creates a new constraints instance.
         *
         * @param maxPathLength      The maximum allowed number of intermediate entities between
         *                           this and the trust chain subject, -1 if not specified.
         * @param namingConstraints  The naming constraints, {@code null} if not specified (implies
         *                           {@link NamingConstraints#NONE}).
         * @param allowedEntityTypes The allowed entity type, {@code null} if not specified (implies
         *                           {@link AllowedEntityTypes#ANY}).
         */
        public Constraints(final int maxPathLength,
                           final NamingConstraints namingConstraints,
                           final AllowedEntityTypes allowedEntityTypes) {

                this.maxPathLength = maxPathLength;
                this.namingConstraints = namingConstraints != null ? namingConstraints : NamingConstraints.NONE;
                this.allowedEntityTypes = allowedEntityTypes != null ? allowedEntityTypes : AllowedEntityTypes.ANY;
        }


        /**
         * Checks if the given number of intermediate entities is permitted.
         *
         * @param numIntermediates The number of intermediate entities between the entity specifying
         *                         the constraints and the trust chain subject. Must be zero or
         *                         greater.
         *
         * @return {@code true} if permitted, else {@code false}.
         */
        public boolean isPermitted(final int numIntermediates) {

                if (numIntermediates < 0) {
                        throw new IllegalArgumentException("The path length must not be negative");
                }

                return getMaxPathLength() <= -1 || numIntermediates <= getMaxPathLength();
        }


        /**
         * Checks if the entity with the specified number of intermediate entities, ID and type is
         * permitted.
         *
         * @param numIntermediates The number of intermediate entities between the entity specifying
         *                         the constraints and the trust chain subject. Must be zero or
         *                         greater.
         * @param entityID         The entity ID. Must not be {@code null}.
         * @param entityType       The entity type. Must not be {@code null}.
         *
         * @return {@code true} if allowed, else {@code false}.
         */
        public boolean isPermitted(final int numIntermediates,
                                   final EntityID entityID,
                                   final EntityType entityType) {

                return isPermitted(numIntermediates) &&
                        namingConstraints.isPermitted(entityID) &&
                        allowedEntityTypes.isAllowed(entityType);
        }


        /**
         * Returns the maximum allowed number of intermediate entities between this and the trust
         * chain subject.
         *
         * @return The maximum allowed number of entities between this and the trust chain subject,
         * -1 if not specified.
         */
        public int getMaxPathLength() {
                return maxPathLength;
        }


        /**
         * Returns the naming constraints.
         *
         * @return The naming constraints.
         */
        public NamingConstraints getNamingConstraints() {
                return namingConstraints;
        }


        /**
         * Returns the allowed entity types.
         *
         * @return The allowed entity types.
         */
        public AllowedEntityTypes getAllowedEntityTypes() {
                return allowedEntityTypes;
        }


        /**
         * Returns a JSON object representation of this constraints instance.
         *
         * @return The JSON object.
         */
        public JSONObject toJSONObject() {

                JSONObject o = new JSONObject();

                if (maxPathLength > -1) {
                        o.put("max_path_length", maxPathLength);
                }

                JSONObject namingConstraints = getNamingConstraints().toJSONObject();

                if (MapUtils.isNotEmpty(namingConstraints)) {
                        o.put("naming_constraints", namingConstraints);
                }

                if (!allowedEntityTypes.allowsAny()) {
                        o.put("allowed_entity_types", allowedEntityTypes.toStringList());
                }

                return o;
        }


        @Override
        public String toJSONString() {
                return toJSONObject().toJSONString();
        }


        @Override
        public boolean equals(Object o) {
                if (this == o) {
                        return true;
                }
                if (!(o instanceof Constraints)) {
                        return false;
                }
                Constraints that = (Constraints)o;
                return getMaxPathLength() == that.getMaxPathLength() &&
                        Objects.equals(getNamingConstraints(), that.getNamingConstraints()) &&
                        getAllowedEntityTypes().equals(that.getAllowedEntityTypes());
        }


        @Override
        public int hashCode() {
                return Objects.hash(getMaxPathLength(), getNamingConstraints(), getAllowedEntityTypes());
        }


        /**
         * Parses a constraints instance from the specified JSON object.
         *
         * @param jsonObject The JSON object. Must not be {@code null}.
         *
         * @return The constraints.
         *
         * @throws ParseException If parsing failed.
         */
        public static Constraints parse(final JSONObject jsonObject)
                throws ParseException {

                int maxPathLength = JSONObjectUtils.getInt(jsonObject, "max_path_length", -1);

                NamingConstraints namingConstraints = NamingConstraints.parse(
                        JSONObjectUtils.getJSONObject(jsonObject, "naming_constraints", null)
                );

                AllowedEntityTypes entityTypes = AllowedEntityTypes.parse(
                        JSONObjectUtils.getStringList(jsonObject, "allowed_entity_types", null)
                );

                return new Constraints(maxPathLength, namingConstraints, entityTypes);
        }
}
