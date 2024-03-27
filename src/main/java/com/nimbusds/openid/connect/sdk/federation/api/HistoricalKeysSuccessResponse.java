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

package com.nimbusds.openid.connect.sdk.federation.api;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.federation.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.*;


/**
 * Historical keys success response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public class HistoricalKeysSuccessResponse extends HistoricalKeysResponse {


        /**
         * The JOSE object type ({@code jwk-set+jwt}).
         */
        public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("jwk-set+jwt");


        /**
         * The content type ({@code application/jwk-set+jwt}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


        /**
         * The issuer.
         */
        private final Issuer iss;


        /**
         * The issue time.
         */
        private final Date iat;


        /**
         * The JWK set.
         */
        private final JWKSet jwkSet;


        /**
         * The JWK set as a signed JWT.
         */
        private final SignedJWT signedJWKSet;


        private HistoricalKeysSuccessResponse(final Issuer iss,
                                              final Date iat,
                                              final JWKSet jwkSet,
                                              final SignedJWT signedJWKSet) {
                this.iss = Objects.requireNonNull(iss);
                this.iat = Objects.requireNonNull(iat);
                this.jwkSet = Objects.requireNonNull(jwkSet);
                this.signedJWKSet = JWTUtils.requireSigned(signedJWKSet);
        }


        /**
         * Returns the issuer.
         *
         * @return The issuer.
         */
        public Issuer getIssuer() {
                return iss;
        }


        /**
         * Returns the issue time.
         *
         * @return The issue time.
         */
        public Date getIssueTime() {
                return iat;
        }


        /**
         * Returns the JWK set.
         *
         * @return The JWK set.
         */
        public JWKSet getJWKSet() {
                return jwkSet;
        }


        /**
         * Returns the signed JWK set.
         *
         * @return The signed JWK set.
         */
        public SignedJWT getSignedJWKSet() {
                return signedJWKSet;
        }


        @Override
        public boolean indicatesSuccess() {
                return true;
        }


        @Override
        public HTTPResponse toHTTPResponse() {
                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(CONTENT_TYPE);
                httpResponse.setBody(getSignedJWKSet().serialize());
                return httpResponse;
        }


        /**
         * Validates the specified JWK for being a public key and including all
         * required parameters.
         *
         * @param jwk The JWK. Must not be {@code null}.
         *
         * @throws JWKException If the JWK is invalid.
         */
        public static void validateJWK(final JWK jwk)
                throws JWKException {

                if (jwk.isPrivate()) {
                        throw new JWKException("The JWK must be public");
                }

                if (jwk.getKeyID() == null) {
                        throw new JWKException("The JWK must have a kid");
                }

                if (jwk.getExpirationTime() == null) {
                        throw new JWKException("The JWK must have an exp");
                }
        }


        /**
         * Validates the specified JWK list for containing only public keys
         * that include all required parameters.
         *
         * @param jwkList The JWK list. Must not be {@code null}.
         *
         * @throws JWKException If an invalid JWK is found.
         */
        public static void validateJWKList(final List<JWK> jwkList)
                throws JWKException {

                for (JWK jwk: jwkList) {
                        try {
                                validateJWK(jwk);
                        } catch (JWKException e) {
                                throw new JWKException("Invalid JWK set: " + e.getMessage());
                        }
                }
        }


        /**
         * Creates a new historical keys success response.
         *
         * @param iss        The issuer. Must not be {@code null}.
         * @param iat        The issue time. Must not be {@code null}.
         * @param jwkSet     The JWK set to sign. Must contain only public keys
         *                   and that include all required parameters. Must not
         *                   be {@code null}.
         * @param signingJWK The private signing JWK. Must contain a key ID and
         *                   not be {@code null}.
         * @param jwsAlg     The signing algorithm. Must be supported by the
         *                   JWK and not be {@code null}.
         *
         * @return The historical keys success response.
         *
         * @throws JOSEException On an internal signing exception.
         */
        public static HistoricalKeysSuccessResponse sign(final Issuer iss,
                                                         final Date iat,
                                                         final JWKSet jwkSet,
                                                         final JWK signingJWK,
                                                         final JWSAlgorithm jwsAlg)
                throws JOSEException {

                Objects.requireNonNull(iss);
                Objects.requireNonNull(iat);

                validateJWKList(jwkSet.getKeys());

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", iss.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(iat));

                SignedJWT signedJWKSet;
                try {
                        signedJWKSet = JWTUtils.sign(
                                signingJWK,
                                true,
                                jwsAlg,
                                JOSE_OBJECT_TYPE,
                                JWTClaimsSet.parse(new JWKSet(jwkSet.getKeys(), customMembers).toJSONObject()));
                } catch (java.text.ParseException e) {
                        throw new JOSEException(e.getMessage(), e);
                }

                return new HistoricalKeysSuccessResponse(iss, iat, jwkSet, signedJWKSet);
        }


        /**
         * Parses a historical keys success response.
         *
         * @param signedJWKSet The signed JWK set. Must not be {@code null}.
         *
         * @return The historical keys success response.
         *
         * @throws ParseException If parsing failed.
         */
        public static HistoricalKeysSuccessResponse parse(final SignedJWT signedJWKSet)
                throws ParseException {

                JWSHeader header = signedJWKSet.getHeader();
                if (! JOSE_OBJECT_TYPE.equals(header.getType())) {
                        throw new ParseException("Missing or invalid JWT typ header");
                }
                if (header.getKeyID() == null) {
                        throw new ParseException("Missing JWT kid header");
                }

                JWTClaimsSet jwtClaimsSet;
                try {
                        jwtClaimsSet = signedJWKSet.getJWTClaimsSet();
                } catch (java.text.ParseException e) {
                        throw new ParseException(e.getMessage());
                }

                String issString = jwtClaimsSet.getIssuer();
                if (issString == null) {
                        throw new ParseException("Missing or invalid iss");
                }

                Date iat = jwtClaimsSet.getIssueTime();
                if (iat == null) {
                        throw new ParseException("Missing or invalid iat");
                }

                JWKSet jwkSet;
                try {
                        jwkSet = JWKSet.parse(signedJWKSet.getPayload().toJSONObject());
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid JWK set: " + e.getMessage(), e);
                }

                try {
                        validateJWKList(jwkSet.getKeys());
                } catch (JWKException e) {
                        throw new ParseException(e.getMessage(), e);
                }

                return new HistoricalKeysSuccessResponse(
                        new Issuer(issString),
                        iat,
                        jwkSet,
                        signedJWKSet
                );
        }


        /**
         * Parses a historical keys success response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The historical keys success response.
         *
         * @throws ParseException If parsing failed.
         */
        public static HistoricalKeysSuccessResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                httpResponse.ensureStatusCode(HTTPResponse.SC_OK);
                httpResponse.ensureEntityContentType(CONTENT_TYPE);
                return parse(httpResponse.getBodyAsSignedJWT());
        }
}
