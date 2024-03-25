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

package com.nimbusds.openid.connect.sdk.federation.entities;

import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;

import java.util.Objects;


/**
 * Common OpenID Federation 1.0 statement.
 */
public abstract class CommonFederationStatement {


        /**
         * The JOSE object type ({@code entity-statement+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("entity-statement+jwt");


        /**
         * The content type ({@code application/entity-statement+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * The statement as signed JWT.
         */
        private final SignedJWT jwt;


        /**
         * The claims set.
         */
        private final CommonFederationClaimsSet claimsSet;


        /**
         * Creates a new common OpenID Federation 1.0 statement.
         *
         * @param jwt       The statement as signed JWT. Must not be
         *                  {@code null}.
         * @param claimsSet The statement claims set. Must not be {@code null}.
         */
        public CommonFederationStatement(final SignedJWT jwt,
                                         final CommonFederationClaimsSet claimsSet) {
                this.claimsSet = Objects.requireNonNull(claimsSet);
                this.jwt = Objects.requireNonNull(jwt);
        }


        /**
         * Returns the subject entity ID.
         *
         * @return The subject entity ID.
         */
        public EntityID getEntityID() {
                return getClaimsSet().getSubjectEntityID();
        }


        /**
         * Returns the signed JWT.
         *
         * @return The signed JWT.
         */
        public SignedJWT getSignedJWT() {
                return jwt;
        }


        /**
         * Returns the claims set.
         *
         * @return The claims set.
         */
        public CommonFederationClaimsSet getClaimsSet() {
                return claimsSet;
        }


        /**
         * Verifies the JWT signature and checks the JWT type header, issue
         * time and expiration time.
         *
         * @param jwkSet The JWK set to use for the signature verification.
         *               Must not be {@code null}.
         *
         * @return The SHA-256 thumbprint of the key used to successfully
         *         verify the signature.
         *
         * @throws BadJOSEException If the signature is invalid or the JWT
         *                          claims verification failed.
         * @throws JOSEException    On an internal JOSE exception.
         */
        public abstract Base64URL verifySignature(final JWKSet jwkSet)
                throws BadJOSEException, JOSEException;
}
