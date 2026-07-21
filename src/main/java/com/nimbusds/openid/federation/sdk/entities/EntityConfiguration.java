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
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.List;
import java.util.Objects;

/**
 * Entity configuration.
 *
 * <p>
 * Related specifications:
 *
 * <ul>
 * <li>OpenID Federation 1.0, section 3.
 * </ul>
 */
@Immutable
public final class EntityConfiguration extends EntityStatement {

        /**
         * Creates a new entity configuration.
         *
         * @param jwt       The entity configuration as signed JWT. Must not be
         *                  {@code null}.
         * @param claimsSet The entity configuration claims set. Must not be
         *                  {@code null}.
         */
        private EntityConfiguration(final SignedJWT jwt,
                        final EntityConfigurationClaimsSet claimsSet) {
                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }

        @Override
        public EntityConfigurationClaimsSet getClaimsSet() {
                return (EntityConfigurationClaimsSet) super.getClaimsSet();
        }

        /**
         * Signs the specified entity configuration claims set.
         *
         * @param claimsSet  The entity configuration claims set. Must not be
         *                   {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. If the
         *                   entity configuration claims set contains a JWK set, the
         *                   signing JWK must be present in it. Must not be
         *                   {@code null}.
         *
         * @return The signed entity configuration.
         *
         * @throws JOSEException If signing failed.
         */
        public static EntityConfiguration sign(final EntityConfigurationClaimsSet claimsSet,
                        final JWK signingJWK)
                        throws JOSEException {

                return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
        }

        /**
         * Signs the specified entity configuration claims set.
         *
         * @param claimsSet  The entity configuration claims set. Must not be
         *                   {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. If the
         *                   entity configuration claims set contains a JWK set, the
         *                   signing JWK must be present in it. Must not be
         *                   {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the JWK and not
         *                   {@code null}.
         *
         * @return The signed entity configuration.
         *
         * @throws JOSEException If signing failed.
         */
        public static EntityConfiguration sign(final EntityConfigurationClaimsSet claimsSet,
                        final JWK signingJWK,
                        final JWSAlgorithm jwsAlg)
                        throws JOSEException {

                JWKSet entityJWKSet = claimsSet.getJWKSet();

                if (entityJWKSet != null && !claimsSet.getJWKSet().containsJWK(signingJWK)) {
                        throw new JOSEException("Signing JWK must be present in the entity configuration JWK set");
                }

                try {
                        return new EntityConfiguration(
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
         * Verifies the signature of this entity configuration using the JWK set
         * contained in the entity configuration claims set.
         *
         * @param permittedJWSAlgs The permitted JWS algorithms. Must not be
         *                         {@code null}.
         *
         * @return The SHA-256 thumbprint of the key used to successfully verify the
         *         signature.
         *
         * @throws BadJOSEException If the signature is invalid, the JWS algorithm is
         *                          not permitted, or the entity configuration claims
         *                          set does not contain a JWK set.
         * @throws JOSEException    If an internal JOSE exception occurred.
         */
        public Base64URL verifySignature(final List<JWSAlgorithm> permittedJWSAlgs)
                        throws BadJOSEException, JOSEException {

                Objects.requireNonNull(permittedJWSAlgs);

                JWKSet jwkSet = getClaimsSet().getJWKSet();
                if (jwkSet == null) {
                        throw new BadJOSEException("Entity configuration claims set does not contain a JWK set");
                }

                return verifySignature(jwkSet, permittedJWSAlgs);
        }

        /**
         * Parses an entity configuration.
         *
         * @param jwt The entity configuration as a signed JWT. Must not be
         *            {@code null}.
         *
         * @return The entity configuration.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityConfiguration parse(final SignedJWT jwt)
                        throws ParseException {

                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        return new EntityConfiguration(
                                        jwt,
                                        new EntityConfigurationClaimsSet(
                                                        JWTUtils.parseSignedJWTClaimsSet(jwt)));
                } catch (ParseException e) {
                        throw new ParseException("Illegal entity configuration: " + e.getMessage(), e);
                }
        }

        /**
         * Parses an entity configuration.
         *
         * @param jwtString The entity configuration as a signed JWT string. Must not be
         *                  {@code null}.
         *
         * @return The entity configuration.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityConfiguration parse(final String jwtString)
                        throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid entity configuration: " + e.getMessage(), e);
                }
        }
}
