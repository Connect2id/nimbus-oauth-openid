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
 * Trust mark.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 7.
 * </ul>
 */
@Immutable
public final class TrustMark extends OpenIDFederationJWT {


        /**
         * The trust mark JOSE object type ({@code trust-mark+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("trust-mark+jwt");


        /**
         * The trust mark content type ({@code application/trust-mark+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * Creates a new trust mark.
         *
         * @param jwt       The trust mark as signed JWT. Must not be {@code null}.
         * @param claimsSet The trust mark claims set. Must not be {@code null}.
         */
        private TrustMark(final SignedJWT jwt,
                          final TrustMarkClaimsSet claimsSet) {
                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }


        @Override
        public TrustMarkClaimsSet getClaimsSet() {
                return (TrustMarkClaimsSet)super.getClaimsSet();
        }


        /**
         * Returns a trust mark entry for this trust mark.
         *
         * @return The trust mark entry.
         */
        public TrustMarkEntry toEntry() {
                return new TrustMarkEntry(this);
        }


        /**
         * Signs the specified trust mark claims set.
         *
         * @param claimsSet  The trust mark claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         *
         * @return The signed trust mark.
         *
         * @throws JOSEException If signing failed.
         */
        public static TrustMark sign(final TrustMarkClaimsSet claimsSet,
                                     final JWK signingJWK)
                throws JOSEException {

                return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
        }


        /**
         * Signs the specified trust mark claims set.
         *
         * @param claimsSet  The trust mark claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the JWK and not
         *                   {@code null}.
         *
         * @return The signed trust mark.
         *
         * @throws JOSEException If signing failed.
         */
        public static TrustMark sign(final TrustMarkClaimsSet claimsSet,
                                     final JWK signingJWK,
                                     final JWSAlgorithm jwsAlg)
                throws JOSEException {

                try {
                        return new TrustMark(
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
         * Parses a trust mark.
         *
         * @param jwt The trust mark as a signed JWT. Must not be {@code null}.
         *
         * @return The trust mark.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMark parse(final SignedJWT jwt)
                throws ParseException {

                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        return new TrustMark(
                                jwt,
                                new TrustMarkClaimsSet(
                                        JWTUtils.parseSignedJWTClaimsSet(jwt)
                                )
                        );
                } catch (ParseException e) {
                        throw new ParseException("Invalid trust mark: " + e.getMessage(), e);
                }
        }


        /**
         * Parses a trust mark.
         *
         * @param jwtString The trust mark as a signed JWT string. Must not be {@code null}.
         *
         * @return The trust mark.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMark parse(final String jwtString)
                throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid trust mark: " + e.getMessage(), e);
                }
        }
}
