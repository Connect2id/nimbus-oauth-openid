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


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.util.URIUtils;
import com.nimbusds.openid.federation.sdk.utils.RequestAuthenticationUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;


/**
 * Historical keys request.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.7.1.
 * </ul>
 */
@Immutable
public class HistoricalKeysRequest extends FederationAPIRequest {


        /**
         * Creates a new historical keys request.
         *
         * @param endpoint The historical keys endpoint. Must not be {@code null}.
         */
        public HistoricalKeysRequest(final URI endpoint) {
                this(endpoint, null);
        }


        /**
         * Creates a new historical keys request.
         *
         * @param endpoint      The historical keys endpoint. Must not be {@code null}.
         * @param privateKeyJWT Optional {@code private_key_jwt} authentication, {@code null} if
         *                      none.
         */
        public HistoricalKeysRequest(final URI endpoint,
                                     final PrivateKeyJWT privateKeyJWT) {
                super(endpoint, privateKeyJWT);
        }


        @Override
        public Map<String, List<String>> toParameters() {
                Map<String, List<String>> params = new HashMap<>();
                if (getPrivateKeyJWT() != null) {
                        params.putAll(getPrivateKeyJWT().toParameters());
                }
                return Collections.unmodifiableMap(params);
        }


        /**
         * Parses a historical keys request from the specified request parameters.
         *
         * @param method The HTTP request method. Must not be {@code null}.
         * @param params The request parameters. Must not be {@code null}.
         *
         * @return The historical keys request.
         *
         * @throws ParseException If parsing failed.
         */
        public static HistoricalKeysRequest parse(final HTTPRequest.Method method,
                                                  final Map<String, List<String>> params)
                throws ParseException {

                PrivateKeyJWT privateKeyJWT = null;
                if (HTTPRequest.Method.POST.equals(method)) {
                        privateKeyJWT = RequestAuthenticationUtils.parsePrivateKeyJWT(params);
                }

                return new HistoricalKeysRequest(null, privateKeyJWT);
        }


        /**
         * Parses a historical keys request from the specified HTTP request.
         *
         * @param httpRequest The HTTP request. Must not be {@code null}.
         *
         * @return The historical keys request.
         *
         * @throws ParseException If parsing failed.
         */
        public static HistoricalKeysRequest parse(final HTTPRequest httpRequest)
                throws ParseException {

                httpRequest.ensureMethods(HTTPRequest.Method.GET, HTTPRequest.Method.POST);
                HistoricalKeysRequest request;
                if (HTTPRequest.Method.GET.equals(httpRequest.getMethod())) {
                        request = parse(HTTPRequest.Method.GET, httpRequest.getQueryStringParameters());
                } else {
                        request = parse(HTTPRequest.Method.POST, httpRequest.getBodyAsFormParameters());
                }

                return new HistoricalKeysRequest(
                        URIUtils.getBaseURI(httpRequest.getURI()),
                        request.getPrivateKeyJWT());
        }
}
