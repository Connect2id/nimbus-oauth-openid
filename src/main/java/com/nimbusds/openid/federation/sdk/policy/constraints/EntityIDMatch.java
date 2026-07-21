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
import com.nimbusds.openid.federation.sdk.entities.EntityID;


/**
 * Entity ID match.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.2.2.
 *     <li>RFC 5280, section 4.2.1.10.
 * </ul>
 */
public abstract class EntityIDMatch {


        /**
         * Matches an entity ID.
         *
         * @param entityID The entity ID to match. Must not be {@code null}.
         *
         * @return {@code true} if the entity ID matches, {@code false} if not.
         */
        public abstract boolean matches(final EntityID entityID);


        @Override
        public abstract String toString();


        @Override
        public abstract boolean equals(final Object other);


        /**
         * Parses an entity ID match from the specified value.
         *
         * @param value The value.
         *
         * @return The {@link EntityIDExactMatch} or {@link EntityIDSubtreeMatch}.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityIDMatch parse(final String value)
                throws ParseException {

                try {
                        return new EntityIDSubtreeMatch(value);
                } catch (IllegalArgumentException e) {
                        try {
                                return new EntityIDExactMatch(new EntityID(value));
                        } catch (IllegalArgumentException e2) {
                                throw new ParseException(e2.getMessage(), e2);
                        }
                }
        }
}
