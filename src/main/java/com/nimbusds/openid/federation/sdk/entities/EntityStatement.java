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

import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationJWT;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;

import java.util.Objects;


/**
 * Entity statement.
 * <p>
 * Related specifications:
 * <ul>
 * <li>OpenID Federation 1.0, section 3.1.
 * </ul>
 */
public abstract class EntityStatement extends OpenIDFederationJWT {


        /**
         * The JOSE object type ({@code entity-statement+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("entity-statement+jwt");


        /**
         * The content type ({@code application/entity-statement+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * Creates a new entity statement.
         *
         * @param jwt       The entity statement as signed JWT. Must not be {@code null}.
         * @param claimsSet The entity statement claims set. Must not be {@code null}.
         */
        protected EntityStatement(final SignedJWT jwt,
                                  final EntityStatementClaimsSet claimsSet) {
                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }


        @Override
        public EntityStatementClaimsSet getClaimsSet() {
                return (EntityStatementClaimsSet)super.getClaimsSet();
        }


        @Override
        public boolean equals(final Object obj) {

                if (this == obj) {
                        return true;
                }

                if (obj == null || getClass() != obj.getClass()) {
                        return false;
                }

                EntityStatement that = (EntityStatement)obj;
                return getSignedJWT().serialize().equals(that.getSignedJWT().serialize());
        }


        @Override
        public int hashCode() {

                return getSignedJWT().serialize().hashCode();
        }


        /**
         * Parses an entity statement.
         *
         * @param jwt The entity statement as a signed JWT. Must not be {@code null}.
         *
         * @return The entity statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityStatement parse(final SignedJWT jwt)
                throws ParseException {

                JWTClaimsSet jwtClaimsSet;
                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        jwtClaimsSet = JWTUtils.parseSignedJWTClaimsSet(jwt);
                } catch (ParseException e) {
                        throw new ParseException("Invalid entity statement: " + e.getMessage(), e);
                }

                String iss = jwtClaimsSet.getIssuer();
                if (iss == null) {
                        throw new ParseException("Invalid entity statement: Missing or invalid iss");
                }
                String sub = jwtClaimsSet.getSubject();
                if (sub == null) {
                        throw new ParseException("Invalid entity statement: Missing or invalid sub");
                }

                // If issuer and subject are the same, it's an entity configuration
                if (iss.equals(sub)) {
                        return EntityConfiguration.parse(jwt);
                }

                return SubordinateStatement.parse(jwt);
        }


        /**
         * Parses an entity statement.
         *
         * @param jwtString The entity statement as a signed JWT string. Must not be {@code null}.
         *
         * @return The entity statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityStatement parse(final String jwtString)
                throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid entity statement: " + e.getMessage(), e);
                }
        }
}
