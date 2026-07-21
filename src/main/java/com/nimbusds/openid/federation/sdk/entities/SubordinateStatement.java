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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Subordinate statement.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 3.
 * </ul>
 */
@Immutable
public final class SubordinateStatement extends EntityStatement {


        /**
         * Creates a new subordinate statement.
         *
         * @param jwt       The subordinate statement as signed JWT. Must not be
         *                  {@code null}.
         * @param claimsSet The subordinate statement claims set. Must not be
         *                  {@code null}.
         */
        private SubordinateStatement(final SignedJWT jwt,
                                     final SubordinateStatementClaimsSet claimsSet) {
                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }


        @Override
        public SubordinateStatementClaimsSet getClaimsSet() {
                return (SubordinateStatementClaimsSet) super.getClaimsSet();
        }


        /**
         * Signs the specified subordinate statement claims set.
         *
         * @param claimsSet  The subordinate statement claims set. Must not be
         *                   {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID.
         *                   Must not be {@code null}.
         *
         * @return The signed subordinate statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static SubordinateStatement sign(final SubordinateStatementClaimsSet claimsSet,
                                                final JWK signingJWK)
                throws JOSEException {

                return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
        }


        /**
         * Signs the specified subordinate statement claims set.
         *
         * @param claimsSet  The subordinate statement claims set. Must not be
         *                   {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID.
         *                   Must not be {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the
         *                   JWK and not {@code null}.
         *
         * @return The signed subordinate statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static SubordinateStatement sign(final SubordinateStatementClaimsSet claimsSet,
                                                final JWK signingJWK,
                                                final JWSAlgorithm jwsAlg)
                throws JOSEException {

                JWKSet subordinateJWKSet = claimsSet.getJWKSet();
                if (subordinateJWKSet == null) {
                        throw new JOSEException("Missing subordinate statement jwks");
                }
                Base64URL jkt = signingJWK.computeThumbprint();
                for (JWK jwk: subordinateJWKSet.getKeys()) {
                        if (jkt.equals(jwk.computeThumbprint())) {
                                throw new JOSEException("The signing JWK must not be present in the subordinate statement jwks");
                        }
                }

                try {
                        return new SubordinateStatement(
                                JWTUtils.sign(
                                        signingJWK,
                                        jwsAlg,
                                        JOSE_OBJECT_TYPE,
                                        claimsSet.toJWTClaimsSet()),
                                claimsSet);
                } catch (ParseException e) {
                        throw new JOSEException(e.getMessage(), e);
                }
        }


        /**
         * Parses a subordinate statement.
         *
         * @param jwt The subordinate statement as a signed JWT. Must not be
         *            {@code null}.
         *
         * @return The subordinate statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static SubordinateStatement parse(final SignedJWT jwt)
                throws ParseException {

                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        return new SubordinateStatement(
                                jwt,
                                new SubordinateStatementClaimsSet(
                                        JWTUtils.parseSignedJWTClaimsSet(jwt)
                                )
                        );
                } catch (ParseException e) {
                        throw new ParseException("Invalid subordinate statement: " + e.getMessage(), e);
                }
        }


        /**
         * Parses a subordinate statement.
         *
         * @param jwtString The subordinate statement as a signed JWT string.
         *                  Must not be {@code null}.
         *
         * @return The subordinate statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static SubordinateStatement parse(final String jwtString)
                throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid entity statement: " + e.getMessage(), e);
                }
        }
}
