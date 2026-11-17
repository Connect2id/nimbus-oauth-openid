/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026 Connect2id Ltd and contributors.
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
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONObject;

import java.util.Map;
import java.util.Objects;


/**
 * Trust mark owner entry.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 3.1.2.
 * </ul>
 */
@Immutable
public final class TrustMarkOwnerEntry implements Map.Entry<TrustMarkType, TrustMarkOwner> {


        /**
         * The trust mark type.
         */
        private final TrustMarkType type;


        /**
         * The trust mark owner.
         */
        private final TrustMarkOwner owner;


        /**
         * Creates a new trust mark owner entry.
         *
         * @param type  The trust mark type. Must not be {@code null}.
         * @param owner The trust mark owner. Must not be {@code null}.
         */
        public TrustMarkOwnerEntry(final TrustMarkType type, final TrustMarkOwner owner) {
                this.type = Objects.requireNonNull(type);
                this.owner = Objects.requireNonNull(owner);
        }


        /**
         * Returns the trust mark type.
         *
         * @return The trust mark type.
         */
        public TrustMarkType getType() {
                return type;
        }


        /**
         * Returns the trust mark owner.
         *
         * @return The trust mark owner.
         */
        public TrustMarkOwner getOwner() {
                return owner;
        }


        @Override
        public TrustMarkType getKey() {
                return getType();
        }


        @Override
        public TrustMarkOwner getValue() {
                return getOwner();
        }


        @Override
        public TrustMarkOwner setValue(final TrustMarkOwner owner) {
                throw new UnsupportedOperationException();
        }


        /**
         * Parses a trust mark owner entry from the specified JSON object entry.
         *
         * @param jsonObjectEntry The JSON object entry to parse. Must not be {@code null}.
         *
         * @return The trust mark owner entry.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkOwnerEntry parse(final Map.Entry<String, Object> jsonObjectEntry)
                throws ParseException {

                TrustMarkType type = TrustMarkType.parse(jsonObjectEntry.getKey());

                if (!(jsonObjectEntry.getValue() instanceof JSONObject)) {
                        throw new ParseException("Invalid trust mark owner");
                }

                TrustMarkOwner owner = TrustMarkOwner.parse((JSONObject) jsonObjectEntry.getValue());

                return new TrustMarkOwnerEntry(type, owner);
        }
}