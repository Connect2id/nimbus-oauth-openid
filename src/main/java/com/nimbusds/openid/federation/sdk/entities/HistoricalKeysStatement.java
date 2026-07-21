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
 * Federation historical keys statement.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.7.2.
 * </ul>
 */
@Immutable
public final class HistoricalKeysStatement extends OpenIDFederationJWT {


        /**
         * The JOSE object type ({@code jwk-set+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("jwk-set+jwt");


        /**
         * The content type ({@code application/jwk-set+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * Creates a new historical keys statement.
         *
         * @param jwt       The historical keys statement as signed JWT. Must not be {@code null}.
         * @param claimsSet The historical keys statement claims set. Must not be {@code null}.
         */
        private HistoricalKeysStatement(final SignedJWT jwt,
                                        final HistoricalKeysStatementClaimsSet claimsSet) {

                super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
        }


        @Override
        public HistoricalKeysStatementClaimsSet getClaimsSet() {
                return (HistoricalKeysStatementClaimsSet)super.getClaimsSet();
        }


        /**
         * Signs the specified historical keys statement claims set.
         *
         * @param claimsSet  The historical keys statement claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID. Must not be
         *                   {@code null}.
         *
         * @return The historical keys statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static HistoricalKeysStatement sign(final HistoricalKeysStatementClaimsSet claimsSet,
                                                   final JWK signingJWK)
                throws JOSEException {

                return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
        }


        /**
         * Signs the specified historical keys statement claims set.
         *
         * @param claimsSet  The historical keys statement claims set. Must not be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID and not be
         *                   {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the JWK and not
         *                   {@code null}.
         *
         * @return The signed historical keys statement.
         *
         * @throws JOSEException If signing failed.
         */
        public static HistoricalKeysStatement sign(final HistoricalKeysStatementClaimsSet claimsSet,
                                                   final JWK signingJWK,
                                                   final JWSAlgorithm jwsAlg)
                throws JOSEException {

                try {
                        return new HistoricalKeysStatement(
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
         * Parses a historical keys statement.
         *
         * @param jwt The historical keys statement as a signed JWT. Must not be {@code null}.
         *
         * @return The historical keys statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static HistoricalKeysStatement parse(final SignedJWT jwt)
                throws ParseException {

                try {
                        JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
                        return new HistoricalKeysStatement(
                                jwt,
                                new HistoricalKeysStatementClaimsSet(
                                        JWTUtils.parseSignedJWTClaimsSet(jwt)
                                )
                        );
                } catch (ParseException e) {
                        throw new ParseException("Invalid historical keys statement: " + e.getMessage(), e);
                }
        }


        /**
         * Parses a historical keys statement.
         *
         * @param jwtString The historical keys statement as a signed JWT string. Must not be
         *                  {@code null}.
         *
         * @return The historical keys statement.
         *
         * @throws ParseException If parsing failed.
         */
        public static HistoricalKeysStatement parse(final String jwtString)
                throws ParseException {

                try {
                        return parse(SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid historical keys statement: " + e.getMessage(), e);
                }
        }
}
