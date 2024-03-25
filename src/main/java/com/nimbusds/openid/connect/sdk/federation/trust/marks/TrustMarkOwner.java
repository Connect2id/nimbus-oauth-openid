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

package com.nimbusds.openid.connect.sdk.federation.trust.marks;


import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import net.minidev.json.JSONObject;

import java.util.Objects;


/**
 * Trust mark owner.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class TrustMarkOwner {


        /**
         * The trust mark owner subject.
         */
        private final Subject sub;


        /**
         * The entity public JWK set.
         */
        private final JWKSet jwks;


        /**
         * Creates a new trust mark owner.
         *
         * @param sub  The subject. Must not be {@code null}.
         * @param jwks The entity public JWK set. Must contain public keys only
         *             and not be {@code null}.
         */
        public TrustMarkOwner(final Subject sub, final JWKSet jwks) {
                this.sub = Objects.requireNonNull(sub, "The sub must not be null");
                this.jwks = Objects.requireNonNull(jwks, "The jwks must not be null");
                if (jwks.containsNonPublicKeys()) {
                        throw new IllegalArgumentException("The jwks must contain public keys only");
                }
        }


        /**
         * Returns the subject. Corresponds to the {@code sub} claim.
         *
         * @return The subject.
         */
        public Subject getSubject() {
                return sub;
        }


        /**
         * Returns the subject entity ID.
         *
         * @return The subject entity ID.
         */
        public EntityID getSubjectEntityID() {
                return new EntityID(getSubject());
        }


        /**
         * Returns the entity public JWK set. Corresponds to the {@code jwks}
         * claim.
         *
         * @return The entity public JWK set.
         */
        public JWKSet getJWKSet() {
                return jwks;
        }


        /**
         * Returns a JSON object representation of this JSON object.
         *
         * @return The JSON object.
         */
        public JSONObject toJSONObject() {
                JSONObject o = new JSONObject();
                o.put("sub", getSubject().getValue());
                o.put("jwks", new JSONObject(getJWKSet().toJSONObject()));
                return o;
        }


        @Override
        public boolean equals(Object o) {
                if (this == o) return true;
                if (!(o instanceof TrustMarkOwner)) return false;
                TrustMarkOwner owner = (TrustMarkOwner) o;
                return Objects.equals(sub, owner.sub) && Objects.equals(jwks, owner.jwks);
        }


        @Override
        public int hashCode() {
                return Objects.hash(sub, jwks);
        }


        /**
         * Parses a trust mark owner from the specified JSON object.
         *
         * @param jsonObject The JSON object. Must not be {@code null}.
         *
         * @return The trust mark owner.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkOwner parse(final JSONObject jsonObject)
                throws ParseException {

                try {
                        Subject sub = Subject.parse(JSONObjectUtils.getString(jsonObject, "sub"));
                        JWKSet jwks = JWKSet.parse(JSONObjectUtils.getJSONObject(jsonObject, "jwks"));

                        if (jwks.containsNonPublicKeys()) {
                                throw new ParseException("The jwks must contain public keys only");
                        }

                        return new TrustMarkOwner(sub, jwks);

                } catch (Exception e) {
                        throw new ParseException("Invalid trust mark owner: " + e.getMessage());
                }
        }
}
