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

package com.nimbusds.openid.federation.sdk.registration;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationJWT;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Explicit OpenID relying party / OAuth 2.0 client registration statement.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 12.2.3.
 * </ul>
 */
@Immutable
public final class ExplicitClientRegistrationStatement extends OpenIDFederationJWT {


        /**
         * The JOSE object type ({@code explicit-registration-response+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("explicit-registration-response+jwt");


        /**
         * The content type ({@code application/explicit-registration-response+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * Creates a new explicit client registration statement.
         *
         * @param jwt       The explicit client registration statement as signed JWT. Must not be
         *                  {@code null}.
         * @param claimsSet The explicit client registration claims set. Must not be {@code null}.
         */
        private ExplicitClientRegistrationStatement(final SignedJWT jwt,
                                                    final ExplicitClientRegistrationClaimsSet claimsSet) {
                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }


        @Override
        public ExplicitClientRegistrationClaimsSet getClaimsSet() {
                return (ExplicitClientRegistrationClaimsSet)super.getClaimsSet();
        }


        /**
         * Signs the specified explicit client registration claims set.
         *
         * @param claimsSet  The explicit client registration claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         *
         * @return The signed explicit client registration statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static ExplicitClientRegistrationStatement sign(final ExplicitClientRegistrationClaimsSet claimsSet,
                                                               final JWK signingJWK)
                throws JOSEException {

                return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
        }


        /**
         * Signs the specified explicit client registration claims set.
         *
         * @param claimsSet  The explicit client registration claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the JWK and not
         *                   {@code null}.
         *
         * @return The signed explicit client registration statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static ExplicitClientRegistrationStatement sign(final ExplicitClientRegistrationClaimsSet claimsSet,
                                                               final JWK signingJWK,
                                                               final JWSAlgorithm jwsAlg)
                throws JOSEException {

                try {
                        return new ExplicitClientRegistrationStatement(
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
         * Parses an explicit client registration statement.
         *
         * @param jwt The explicit client registration statement as a signed JWT. Must not be
         *            {@code null}.
         *
         * @return The explicit client registration statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExplicitClientRegistrationStatement parse(final SignedJWT jwt)
                throws ParseException {

                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        return new ExplicitClientRegistrationStatement(
                                jwt,
                                new ExplicitClientRegistrationClaimsSet(
                                        JWTUtils.parseSignedJWTClaimsSet(jwt)
                                )
                        );
                } catch (ParseException e) {
                        throw new ParseException("Illegal explicit client registration statement: " + e.getMessage(), e);
                }
        }


        /**
         * Parses an explicit client registration statement.
         *
         * @param jwtString The explicit client registration statement as a signed JWT string. Must
         *                  not be {@code null}.
         *
         * @return The explicit client registration statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExplicitClientRegistrationStatement parse(final String jwtString)
                throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid explicit client registration statement: " + e.getMessage(), e);
                }
        }
}
