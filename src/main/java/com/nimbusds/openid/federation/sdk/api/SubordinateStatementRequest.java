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
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.utils.RequestAuthenticationUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Subordinate statement request.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.1.
 * </ul>
 */
@Immutable
public class SubordinateStatementRequest extends FederationAPIRequest {


        /**
         * The subject.
         */
        private final Subject subject;


        /**
         * Creates a new subordinate statement request.
         *
         * @param endpoint The fetch endpoint. Must not be {@code null}.
         * @param subject  The subject entity identifier. Must not be {@code null}.
         */
        public SubordinateStatementRequest(final URI endpoint, final Subject subject) {
                this(endpoint, null, subject);
        }


        /**
         * Creates a new subordinate statement request.
         *
         * @param endpoint The fetch endpoint. Must not be {@code null}.
         * @param subject  The subject entity identifier. Must not be {@code null}.
         */
        public SubordinateStatementRequest(final URI endpoint, final EntityID subject) {
                this(endpoint, null, new Subject(subject.getValue()));
        }


        /**
         * Creates a new subordinate statement request.
         *
         * @param endpoint      The fetch endpoint. Must not be {@code null}.
         * @param privateKeyJWT Optional {@code private_key_jwt} authentication, {@code null} if
         *                      none.
         * @param subject       The subject entity identifier. Must not be {@code null}.
         */
        public SubordinateStatementRequest(final URI endpoint,
                                           final PrivateKeyJWT privateKeyJWT,
                                           final Subject subject) {
                super(endpoint, privateKeyJWT);
                this.subject = Objects.requireNonNull(subject);
        }


        /**
         * Creates a new subordinate statement request.
         *
         * @param endpoint      The fetch endpoint. Must not be {@code null}.
         * @param privateKeyJWT Optional {@code private_key_jwt} authentication, {@code null} if
         *                      none.
         * @param subject       The subject entity identifier. Must not be {@code null}.
         */
        public SubordinateStatementRequest(final URI endpoint,
                                           final PrivateKeyJWT privateKeyJWT,
                                           final EntityID subject) {
                this(endpoint, privateKeyJWT, new Subject(subject.getValue()));
        }


        /**
         * Returns the subject.
         *
         * @return The subject.
         */
        public Subject getSubject() {
                return subject;
        }


        /**
         * Returns the subject entity ID.
         *
         * @return The subject entity ID.
         */
        public EntityID getSubjectEntityID() {
                return new EntityID(getSubject().getValue());
        }


        @Override
        public Map<String, List<String>> toParameters() {

                Map<String, List<String>> params = new HashMap<>();
                if (getPrivateKeyJWT() != null) {
                        params.putAll(getPrivateKeyJWT().toParameters());
                }
                params.put("sub", Collections.singletonList(getSubject().getValue()));
                return params;
        }


        /**
         * Parses a subordinate statement request from the specified parameters.
         *
         * @param method The HTTP method. Must not be {@code null}.
         * @param params The parameters. Must not be {@code null}.
         *
         * @return The subordinate statement request.
         *
         * @throws ParseException If parsing failed.
         */
        public static SubordinateStatementRequest parse(final HTTPRequest.Method method,
                                                        final Map<String, List<String>> params)
                throws ParseException {

                PrivateKeyJWT privateKeyJWT = null;
                if (HTTPRequest.Method.POST.equals(method)) {
                        privateKeyJWT = RequestAuthenticationUtils.parsePrivateKeyJWT(params);
                }

                String subjectValue = MultivaluedMapUtils.getFirstValue(params, "sub");
                if (StringUtils.isBlank(subjectValue)) {
                        throw new ParseException("Missing or invalid sub");
                }
                return new SubordinateStatementRequest(null, privateKeyJWT, new Subject(subjectValue));
        }


        /**
         * Parses a subordinate statement request from the specified HTTP request.
         *
         * @param httpRequest The HTTP request. Must not be {@code null}.
         *
         * @return The subordinate statement request.
         *
         * @throws ParseException If parsing failed.
         */
        public static SubordinateStatementRequest parse(final HTTPRequest httpRequest)
                throws ParseException {

                httpRequest.ensureMethods(HTTPRequest.Method.GET, HTTPRequest.Method.POST);

                SubordinateStatementRequest request;
                if (HTTPRequest.Method.GET.equals(httpRequest.getMethod())) {
                        request = parse(HTTPRequest.Method.GET, httpRequest.getQueryStringParameters());
                } else {
                        request = parse(HTTPRequest.Method.POST, httpRequest.getBodyAsFormParameters());
                }

                return new SubordinateStatementRequest(
                        URIUtils.getBaseURI(httpRequest.getURI()),
                        request.getPrivateKeyJWT(),
                        request.getSubject());
        }
}
