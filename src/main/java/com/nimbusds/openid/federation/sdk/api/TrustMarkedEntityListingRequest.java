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
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.oauth2.sdk.util.URIUtils;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import com.nimbusds.openid.federation.sdk.utils.RequestAuthenticationUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Trust-marked entity listing request.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.5.1.
 * </ul>
 */
@Immutable
public class TrustMarkedEntityListingRequest extends FederationAPIRequest {


        /**
         * The trust mark type.
         */
        private final TrustMarkType trustMarkType;


        /**
         * Optional trust mark subject.
         */
        private final Subject sub;


        /**
         * Creates a new trust-marked entity listing request.
         *
         * @param endpoint      The trust marked entity list endpoint. Must not be {@code null}.
         * @param trustMarkType The trust mark type. Must not be {@code null}.
         * @param sub           The trust mark subject, {@code null} if not specified.
         */
        public TrustMarkedEntityListingRequest(final URI endpoint,
                                               final TrustMarkType trustMarkType,
                                               final Subject sub) {
                this(endpoint, null, trustMarkType, sub);
        }


        /**
         * Creates a new trust-marked entity listing request.
         *
         * @param endpoint      The trust marked entity list endpoint. Must not be {@code null}.
         * @param privateKeyJWT Optional {@code private_key_jwt} authentication, {@code null} if
         *                      none.
         * @param trustMarkType The trust mark type. Must not be {@code null}.
         * @param sub           The trust mark subject, {@code null} if not specified.
         */
        public TrustMarkedEntityListingRequest(final URI endpoint,
                                               final PrivateKeyJWT privateKeyJWT,
                                               final TrustMarkType trustMarkType,
                                               final Subject sub) {
                super(endpoint, privateKeyJWT);
                this.trustMarkType = Objects.requireNonNull(trustMarkType);
                this.sub = sub;
        }


        /**
         * Returns the trust mark type.
         *
         * @return The trust mark type.
         */
        public TrustMarkType getTrustMarkType() {
                return trustMarkType;
        }


        /**
         * Returns the trust mark subject.
         *
         * @return The trust mark subject, {@code null} if not specified.
         */
        public Subject getSubject() {
                return sub;
        }


        @Override
        public Map<String, List<String>> toParameters() {
                Map<String, List<String>> params = new HashMap<>();
                if (getPrivateKeyJWT() != null) {
                        params.putAll(getPrivateKeyJWT().toParameters());
                }
                params.put("trust_mark_type", Collections.singletonList(getTrustMarkType().getValue()));
                if (getSubject() != null) {
                        params.put("sub", Collections.singletonList(getSubject().getValue()));
                }
                return Collections.unmodifiableMap(params);
        }


        /**
         * Parses a trust-marked entity listing request from the specified request parameters.
         *
         * @param method The HTTP request method. Must not be {@code null}.
         * @param params The request parameters. Must not be {@code null}.
         *
         * @return The trust-marked entity listing request.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkedEntityListingRequest parse(final HTTPRequest.Method method,
                                                            final Map<String, List<String>> params)
                throws ParseException {

                PrivateKeyJWT privateKeyJWT = null;
                if (HTTPRequest.Method.POST.equals(method)) {
                        privateKeyJWT = RequestAuthenticationUtils.parsePrivateKeyJWT(params);
                }

                TrustMarkType trustMarkType;
                try {
                        trustMarkType = TrustMarkType.parse(MultivaluedMapUtils.getFirstValue(params, "trust_mark_type"));
                } catch (ParseException e) {
                        throw new ParseException("Missing or invalid trust_mark_type: " + e.getMessage());
                }

                Subject sub = null;
                String value = MultivaluedMapUtils.getFirstValue(params, "sub");
                if (StringUtils.isNotBlank(value)) {
                        sub = new Subject(value);
                }

                return new TrustMarkedEntityListingRequest(null, privateKeyJWT, trustMarkType, sub);
        }


        /**
         * Parses a trust-marked entity listing request from the specified HTTP request.
         *
         * @param httpRequest The HTTP request. Must not be {@code null}.
         *
         * @return The trust marked entity listing request.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkedEntityListingRequest parse(final HTTPRequest httpRequest)
                throws ParseException {

                httpRequest.ensureMethods(HTTPRequest.Method.GET, HTTPRequest.Method.POST);
                TrustMarkedEntityListingRequest request;
                if (HTTPRequest.Method.GET.equals(httpRequest.getMethod())) {
                        request = parse(HTTPRequest.Method.GET, httpRequest.getQueryStringParameters());
                } else {
                        request = parse(HTTPRequest.Method.POST, httpRequest.getBodyAsFormParameters());
                }

                return new TrustMarkedEntityListingRequest(
                        URIUtils.getBaseURI(httpRequest.getURI()),
                        request.getPrivateKeyJWT(),
                        request.getTrustMarkType(),
                        request.getSubject());
        }
}
