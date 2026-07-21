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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.oauth2.sdk.util.URIUtils;
import com.nimbusds.openid.federation.sdk.utils.RequestAuthenticationUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Trust mark status request.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.4.1.
 * </ul>
 */
@Immutable
public class TrustMarkStatusRequest extends FederationAPIRequest {


        /**
         * The trust mark.
         */
        private final SignedJWT trustMarkJWT;


        /**
         * Creates a new trust mark status request.
         *
         * @param endpoint     The trust mark status endpoint. Must not be {@code null}.
         * @param trustMarkJWT The trust mark JWT. Must not be {@code null}.
         */
        public TrustMarkStatusRequest(final URI endpoint,
                                      final SignedJWT trustMarkJWT) {
                super(endpoint);
                this.trustMarkJWT = Objects.requireNonNull(trustMarkJWT);
        }


        /**
         * Creates a new trust mark status request.
         *
         * @param endpoint      The trust mark status endpoint. Must not be {@code null}.
         * @param privateKeyJWT Optional {@code private_key_jwt} authentication, {@code null} if
         *                      none.
         * @param trustMarkJWT  The trust mark JWT. Must not be {@code null}.
         */
        public TrustMarkStatusRequest(final URI endpoint,
                                      final PrivateKeyJWT privateKeyJWT,
                                      final SignedJWT trustMarkJWT) {
                super(endpoint, privateKeyJWT);
                this.trustMarkJWT = Objects.requireNonNull(trustMarkJWT);
        }


        /**
         * Returns the trust mark JWT.
         *
         * @return The trust mark JWT.
         */
        public SignedJWT getTrustMarkJWT() {
                return trustMarkJWT;
        }


        @Override
        public boolean requiresPOST() {
                return true;
        }


        @Override
        public Map<String, List<String>> toParameters() {
                Map<String, List<String>> params = new LinkedHashMap<>();
                if (getPrivateKeyJWT() != null) {
                        params.putAll(getPrivateKeyJWT().toParameters());
                }
                if (getTrustMarkJWT() != null) {
                        params.put("trust_mark", Collections.singletonList(getTrustMarkJWT().serialize()));
                }
                return params;
        }


        /**
         * Parses a trust mark status request from the specified request parameters.
         *
         * @param method The HTTP request method. Must not be {@code null}.
         * @param params The request parameters. Must not be {@code null}.
         *
         * @return The trust mark status request.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkStatusRequest parse(final HTTPRequest.Method method,
                                                   final Map<String, List<String>> params)
                throws ParseException {

                PrivateKeyJWT privateKeyJWT = null;
                if (HTTPRequest.Method.POST.equals(method)) {
                        privateKeyJWT = RequestAuthenticationUtils.parsePrivateKeyJWT(params);
                }

                String jwtString = MultivaluedMapUtils.getFirstValue(params, "trust_mark");
                if (StringUtils.isBlank(jwtString)) {
                        throw new ParseException("Missing or invalid trust_mark");
                }

                try {
                        return new TrustMarkStatusRequest(null, privateKeyJWT, SignedJWT.parse(jwtString));
                } catch (java.text.ParseException e) {
                        throw new ParseException("Invalid trust mark: " + e.getMessage(), e);
                }
        }


        /**
         * Parses a trust mark status request from the specified HTTP request.
         *
         * @param httpRequest The HTTP request. Must not be {@code null}.
         *
         * @return The trust mark status request.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkStatusRequest parse(final HTTPRequest httpRequest)
                throws ParseException {

                httpRequest.ensureMethods(HTTPRequest.Method.GET, HTTPRequest.Method.POST);
                TrustMarkStatusRequest request;
                if (HTTPRequest.Method.GET.equals(httpRequest.getMethod())) {
                        request = parse(HTTPRequest.Method.GET, httpRequest.getQueryStringParameters());
                } else {
                        request = parse(HTTPRequest.Method.POST, httpRequest.getBodyAsFormParameters());
                }
                return new TrustMarkStatusRequest(
                        URIUtils.getBaseURI(httpRequest.getURI()),
                        request.getPrivateKeyJWT(),
                        request.getTrustMarkJWT());
        }
}
