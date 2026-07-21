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

package com.nimbusds.openid.federation.sdk.common;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;

import java.util.List;
import java.util.Objects;


/**
 * OpenID Federation JWT.
 */
public abstract class OpenIDFederationJWT {


        /**
         * The signed JWT.
         */
        private final SignedJWT jwt;


        /**
         * The JWT claims set.
         */
        private final OpenIDFederationClaimsSet claimsSet;


        /**
         * Creates an OpenID Federation JWT.
         *
         * @param jwt       The signed JWT. Must not be {@code null}.
         * @param claimsSet The JWT claims set. Must not be {@code null}.
         */
        public OpenIDFederationJWT(final SignedJWT jwt,
                                   final OpenIDFederationClaimsSet claimsSet) {
                this.claimsSet = Objects.requireNonNull(claimsSet);
                this.jwt = Objects.requireNonNull(jwt);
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
         * Returns the JWT claims set.
         *
         * @return The JWT claims set.
         */
        public OpenIDFederationClaimsSet getClaimsSet() {
                return claimsSet;
        }


        /**
         * Verifies the JWT signature.
         *
         * @param jwkSet           The JWK set for the signature verification.
         *                         Must not be {@code null}.
         * @param permittedJWSAlgs The permitted JWS algorithms. Must not be
         *                         {@code null}.
         *
         * @return The SHA-256 thumbprint of the key used to successfully
         *         verify the signature.
         *
         * @throws BadJOSEException If the signature is invalid or the JWS
         *                          algorithm is not permitted.
         * @throws JOSEException    If an internal JOSE exception occurred.
         */
        public Base64URL verifySignature(final JWKSet jwkSet,
                                         final List<JWSAlgorithm> permittedJWSAlgs)
                throws BadJOSEException, JOSEException {

                Objects.requireNonNull(jwkSet);
                Objects.requireNonNull(permittedJWSAlgs);

                return JWTUtils.verifySignature(getSignedJWT(), jwkSet, permittedJWSAlgs);
        }
}
