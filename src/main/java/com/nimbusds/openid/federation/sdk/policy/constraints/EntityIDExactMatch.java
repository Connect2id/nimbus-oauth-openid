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


import com.nimbusds.openid.federation.sdk.entities.EntityID;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Entity ID exact match.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.2.2.
 *     <li>RFC 5280, section 4.2.1.10.
 * </ul>
 */
@Immutable
public final class EntityIDExactMatch extends EntityIDMatch {


        /**
         * The entity ID to match exactly.
         */
        private final EntityID entityID;


        /**
         * Creates a new entity ID exact match.
         *
         * @param entityID The entity ID to match exactly. Must not be {@code null}.
         */
        public EntityIDExactMatch(final EntityID entityID) {
                this.entityID = Objects.requireNonNull(entityID);
        }


        @Override
        public boolean matches(final EntityID entityID) {
                return this.entityID.equals(entityID);
        }


        @Override
        public String toString() {
                return entityID.getValue();
        }


        @Override
        public boolean equals(Object o) {
                if (this == o) {
                        return true;
                }
                if (!(o instanceof EntityIDExactMatch)) {
                        return false;
                }
                EntityIDExactMatch that = (EntityIDExactMatch)o;
                return entityID.equals(that.entityID);
        }


        @Override
        public int hashCode() {
                return Objects.hash(entityID);
        }
}
