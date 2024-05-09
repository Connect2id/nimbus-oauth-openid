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

package com.nimbusds.openid.connect.sdk.federation.policy.constraints;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.oauth2.sdk.util.MapUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONAware;
import net.minidev.json.JSONObject;

import java.util.LinkedList;
import java.util.List;
import java.util.Objects;


/**
 * Naming constraints.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public final class NamingConstraints implements JSONAware {


        /**
         * No naming constraints.
         */
        public static final NamingConstraints NONE = new NamingConstraints(null, null);


        /**
         * The permitted entity IDs.
         */
        private final List<EntityIDMatch> permittedEntityIDs;


        /**
         * The excluded entity IDs.
         */
        private final List<EntityIDMatch> excludedEntityIDs;


        /**
         * Creates a new naming constraints instance.
         *
         * @param permittedEntityIDs The permitted entity IDs, {@code null} if
         *                           not specified.
         * @param excludedEntityIDs  The excluded entities, {@code null} if not
         *                           specified.
         */
        public NamingConstraints(final List<EntityIDMatch> permittedEntityIDs,
                                 final List<EntityIDMatch> excludedEntityIDs) {
                this.permittedEntityIDs = permittedEntityIDs;
                this.excludedEntityIDs = excludedEntityIDs;
        }


        /**
         * Returns the permitted entity IDs.
         *
         * @return The permitted entity IDs, {@code null} not specified.
         */
        public List<EntityIDMatch> getPermittedEntityIDs() {
                return permittedEntityIDs;
        }


        /**
         * Returns the excluded entity IDs.
         *
         * @return The excluded entity IDs, {@code null} if not specified.
         */
        public List<EntityIDMatch> getExcludedEntityIDs() {
                return excludedEntityIDs;
        }


        /**
         * Checks if the specified entity ID is permitted.
         *
         * @param entityID The entity ID. Must not be {@code null}.
         *
         * @return {@code true} if permitted, else {@code false}.
         */
        public boolean isPermitted(final EntityID entityID) {

                if (CollectionUtils.isEmpty(getExcludedEntityIDs()) && CollectionUtils.isEmpty(getPermittedEntityIDs())) {
                        return true;
                }

                // The excluded check comes before the permitted check
                if (CollectionUtils.isNotEmpty(getExcludedEntityIDs())) {

                        for (EntityIDMatch constraint: getExcludedEntityIDs()) {
                                if (constraint.matches(entityID)) {
                                        return false;
                                }
                        }
                }

                if (CollectionUtils.isNotEmpty(getPermittedEntityIDs())) {

                        for (EntityIDMatch constraint: getPermittedEntityIDs()) {
                                if (constraint.matches(entityID)) {
                                        return true;
                                }
                        }
                } else {
                        // If reached so far - permitted
                        return true;
                }

                return false;
        }


        /**
         * Returns a JSON object representation of this naming constraints
         * instance.
         *
         * @return The JSON object.
         */
        public JSONObject toJSONObject() {

                JSONObject o = new JSONObject();

                if (CollectionUtils.isNotEmpty(permittedEntityIDs)) {
                        List<String> vals = new LinkedList<>();
                        for (EntityIDMatch v: permittedEntityIDs) {
                                vals.add(v.toString());
                        }
                        o.put("permitted", vals);
                }

                if (CollectionUtils.isNotEmpty(excludedEntityIDs)) {
                        List<String> vals = new LinkedList<>();
                        for (EntityIDMatch v: excludedEntityIDs) {
                                vals.add(v.toString());
                        }
                        o.put("excluded", vals);
                }

                if (MapUtils.isEmpty(o)) {
                        return null;
                }

                return o;
        }


        @Override
        public String toJSONString() {
                JSONObject o = toJSONObject();
                return o != null ? o.toJSONString() : null;
        }


        @Override
        public String toString() {
                return toJSONString();
        }


        @Override
        public boolean equals(Object o) {
                if (this == o) return true;
                if (!(o instanceof NamingConstraints)) return false;
                NamingConstraints that = (NamingConstraints) o;
                return Objects.equals(getPermittedEntityIDs(), that.getPermittedEntityIDs()) && Objects.equals(getExcludedEntityIDs(), that.getExcludedEntityIDs());
        }

        @Override
        public int hashCode() {
                return Objects.hash(getPermittedEntityIDs(), getExcludedEntityIDs());
        }


        /**
         * Parses a naming constraints instance from the specified JSON object.
         *
         * @param jsonObject The JSON object, {@code null} if not specified.
         *
         * @return The naming constraints.
         *
         * @throws ParseException If parsing failed.
         */
        public static NamingConstraints parse(final JSONObject jsonObject)
                throws ParseException {

                if (MapUtils.isEmpty(jsonObject)) {
                        return NONE;
                }

                List<EntityIDMatch> permitted = null;
                List<String> values = JSONObjectUtils.getStringList(jsonObject, "permitted", null);
                if (values != null) {
                        permitted = new LinkedList<>();
                        for (String v: values) {
                                if (v != null) {
                                        permitted.add(EntityIDMatch.parse(v));
                                }
                        }
                }

                List<EntityIDMatch> excluded = null;
                values = JSONObjectUtils.getStringList(jsonObject, "excluded", null);
                if (values != null) {
                        excluded = new LinkedList<>();
                        for (String v: values) {
                                if (v != null) {
                                        excluded.add(EntityIDMatch.parse(v));
                                }
                        }
                }

                return new NamingConstraints(permitted, excluded);
        }
}
