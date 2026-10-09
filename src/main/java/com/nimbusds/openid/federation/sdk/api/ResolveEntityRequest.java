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
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.oauth2.sdk.util.URIUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.utils.RequestAuthenticationUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Resolve entity request.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.3.1.
 * </ul>
 */
@Immutable
public class ResolveEntityRequest extends FederationAPIRequest {


        /**
         * The subject.
         */
        private final Subject subject;


        /**
         * The trust anchor.
         */
        private final EntityID trustAnchor;


        /**
         * The optional specific entity types to resolve.
         */
        private final Set<EntityType> entityTypes;


        /**
         * Creates a new resolve entity request.
         *
         * @param endpoint    The resolve endpoint. Must not be {@code null}.
         * @param subject     The subject. Must not be {@code null}.
         * @param trustAnchor The trust anchor. Must not be {@code null}.
         * @param entityTypes The specific entity types to resolve, empty set or
         *                    {@code null} if not specified.
         */
        public ResolveEntityRequest(final URI endpoint,
                                    final Subject subject,
                                    final EntityID trustAnchor,
                                    final Set<EntityType> entityTypes) {

                this(endpoint, null, subject, trustAnchor, entityTypes);
        }


        /**
         * Creates a new resolve entity request.
         *
         * @param endpoint      The resolve endpoint. Must not be {@code null}.
         * @param privateKeyJWT Optional {@code private_key_jwt} authentication, {@code null} if
         *                      none.
         * @param subject       The subject. Must not be {@code null}.
         * @param trustAnchor   The trust anchor. Must not be {@code null}.
         * @param entityTypes   The specific entity types to resolve, empty set or
         *                      {@code null} if not specified.
         */
        public ResolveEntityRequest(final URI endpoint,
                                    final PrivateKeyJWT privateKeyJWT,
                                    final Subject subject,
                                    final EntityID trustAnchor,
                                    final Set<EntityType> entityTypes) {

                super(endpoint, privateKeyJWT);
                this.subject = Objects.requireNonNull(subject);
                this.trustAnchor = Objects.requireNonNull(trustAnchor);
                this.entityTypes = entityTypes != null ?
                        Collections.unmodifiableSet(entityTypes) :
                        Collections.emptySet();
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
                return new EntityID(subject);
        }


        /**
         * Returns the trust anchor.
         *
         * @return The trust anchor.
         */
        public EntityID getTrustAnchor() {
                return trustAnchor;
        }


        /**
         * Returns the entity types to resolve.
         *
         * @return The entity types, empty set if not specified.
         */
        public Set<EntityType> getEntityTypes() {
                return entityTypes;
        }


        @Override
        public Map<String, List<String>> toParameters() {
                Map<String, List<String>> params = new LinkedHashMap<>();
                if (getPrivateKeyJWT() != null) {
                        params.putAll(getPrivateKeyJWT().toParameters());
                }
                params.put("sub", Collections.singletonList(getSubject().getValue()));
                params.put("trust_anchor", Collections.singletonList(getTrustAnchor().getValue()));
                if (CollectionUtils.isNotEmpty(getEntityTypes())) {
                        params.put("entity_type", Identifier.toStringList(getEntityTypes()));
                }
                return params;
        }


        /**
         * Parses a resolve entity request from the specified parameters.
         *
         * @param method The HTTP method. Must not be {@code null}.
         * @param params The parameters. Must not be {@code null}.
         *
         * @return The resolve entity request.
         *
         * @throws ParseException If parsing failed.
         */
        public static ResolveEntityRequest parse(final HTTPRequest.Method method,
                                                 final Map<String, List<String>> params)
                throws ParseException {

                PrivateKeyJWT privateKeyJWT = null;
                if (HTTPRequest.Method.POST.equals(method)) {
                        privateKeyJWT = RequestAuthenticationUtils.parsePrivateKeyJWT(params);
                }

                String value = MultivaluedMapUtils.getFirstValue(params, "sub");
                if (StringUtils.isBlank(value)) {
                        throw new ParseException("Missing or invalid sub");
                }
                Subject subject = new Subject(value);

                value = MultivaluedMapUtils.getFirstValue(params, "trust_anchor");
                if (StringUtils.isBlank(value)) {
                        throw new ParseException("Missing or invalid trust_anchor");
                }
                EntityID anchor = new EntityID(value);

                Set<EntityType> entityTypes = null;
                List<String> entityTypeValues = params.get("entity_type");
                if (CollectionUtils.isNotEmpty(entityTypeValues)) {
                        entityTypes = new HashSet<>();
                        for (String v: entityTypeValues) {
                                if (StringUtils.isNotBlank(v)) {
                                        entityTypes.add(EntityType.parse(v));
                                }
                        }
                }

                return new ResolveEntityRequest(null, privateKeyJWT, subject, anchor, entityTypes);
        }


        /**
         * Parses a resolve entity request from the specified HTTP request.
         *
         * @param httpRequest The HTTP request. Must not be {@code null}.
         *
         * @return The resolve entity request.
         *
         * @throws ParseException If parsing failed.
         */
        public static ResolveEntityRequest parse(final HTTPRequest httpRequest)
                throws ParseException {

                httpRequest.ensureMethods(HTTPRequest.Method.GET, HTTPRequest.Method.POST);

                ResolveEntityRequest request;
                if (HTTPRequest.Method.GET.equals(httpRequest.getMethod())) {
                        request = parse(HTTPRequest.Method.GET, httpRequest.getQueryStringParameters());
                } else {
                        request = parse(HTTPRequest.Method.POST, httpRequest.getBodyAsFormParameters());
                }

                return new ResolveEntityRequest(
                        URIUtils.getBaseURI(httpRequest.getURI()),
                        request.getPrivateKeyJWT(),
                        request.getSubject(),
                        request.getTrustAnchor(),
                        request.getEntityTypes());
        }
}
