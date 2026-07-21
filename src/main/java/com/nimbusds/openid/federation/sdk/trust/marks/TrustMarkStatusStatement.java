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

package com.nimbusds.openid.federation.sdk.trust.marks;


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
 * Trust mark status statement.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.4.2.
 * </ul>
 */
@Immutable
public final class TrustMarkStatusStatement extends OpenIDFederationJWT {


        /**
         * The trust mark status statement JOSE object type
         * ({@code trust-mark-status-response+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("trust-mark-status-response+jwt");


        /**
         * The trust mark status statement content type ({@code application/trust-mark+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * Creates a new trust mark status statement.
         *
         * @param jwt       The trust mark status statement as signed JWT. Must not be
         *                  {@code null}.
         * @param claimsSet The trust mark status claims set. Must not be {@code null}.
         */
        private TrustMarkStatusStatement(final SignedJWT jwt,
                                         final TrustMarkStatusClaimsSet claimsSet) {
                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }


        @Override
        public TrustMarkStatusClaimsSet getClaimsSet() {
                return (TrustMarkStatusClaimsSet)super.getClaimsSet();
        }


        /**
         * Signs the specified trust mark status claims set.
         *
         * @param claimsSet  The trust mark status claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         *
         * @return The signed trust mark.
         *
         * @throws JOSEException If signing failed.
         */
        public static TrustMarkStatusStatement sign(final TrustMarkStatusClaimsSet claimsSet,
                                                    final JWK signingJWK)
                throws JOSEException {

                return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
        }


        /**
         * Signs the specified trust mark status claims set.
         *
         * @param claimsSet  The trust mark status claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the JWK and not
         *                   {@code null}.
         *
         * @return The signed trust mark.
         *
         * @throws JOSEException If signing failed.
         */
        public static TrustMarkStatusStatement sign(final TrustMarkStatusClaimsSet claimsSet,
                                                    final JWK signingJWK,
                                                    final JWSAlgorithm jwsAlg)
                throws JOSEException {

                try {
                        return new TrustMarkStatusStatement(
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
         * Parses a trust mark status statement.
         *
         * @param jwt The trust mark status statement as a signed JWT. Must not be {@code null}.
         *
         * @return The trust mark status statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkStatusStatement parse(final SignedJWT jwt)
                throws ParseException {

                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        return new TrustMarkStatusStatement(
                                jwt,
                                new TrustMarkStatusClaimsSet(
                                        JWTUtils.parseSignedJWTClaimsSet(jwt)
                                )
                        );
                } catch (ParseException e) {
                        throw new ParseException("Invalid trust mark status statement: " + e.getMessage(), e);
                }
        }


        /**
         * Parses a trust mark status statement.
         *
         * @param jwtString The trust mark as a signed JWT string. Must not be {@code null}.
         *
         * @return The trust mark status statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkStatusStatement parse(final String jwtString)
                throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid trust mark status statement: " + e.getMessage(), e);
                }
        }
}
