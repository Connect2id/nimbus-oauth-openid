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

package com.nimbusds.openid.federation.sdk.registration;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.oauth2.sdk.AbstractRequest;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.SerializeException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.trust.InvalidTrustChainException;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONArray;

import java.net.URI;
import java.util.Objects;


/**
 * Explicit client registration request for an OpenID relying party / OAuth 2.0 client that is an
 * OpenID Federation entity.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 12.2.1.
 * </ul>
 */
@Immutable
public class ExplicitClientRegistrationRequest extends AbstractRequest {


        /**
         * The entity configuration, {@code null} if a trust chain is specified.
         */
        private final EntityConfiguration entityConfiguration;


        /**
         * The trust chain, {@code null} if an entity configuration is specified.
         */
        private final TrustChain trustChain;


        /**
         * Creates a new explicit client registration request with an entity configuration.
         *
         * @param uri                 The URI of the federation registration endpoint. May be
         *                            {@code null} if the {@link #toHTTPRequest} method will not be
         *                            used.
         * @param entityConfiguration The entity configuration of the client. Must not be
         *                            {@code null}.
         */
        public ExplicitClientRegistrationRequest(final URI uri,
                                                 final EntityConfiguration entityConfiguration) {
                super(uri);
                this.entityConfiguration = Objects.requireNonNull(entityConfiguration);
                trustChain = null;
        }


        /**
         * Creates a new explicit client registration request with a trust chain.
         *
         * @param uri        The URI of the federation registration endpoint. May be {@code null} if
         *                   the {@link #toHTTPRequest} method will not be used.
         * @param trustChain The trust chain for the client. Must not be {@code null}.
         */
        public ExplicitClientRegistrationRequest(final URI uri, final TrustChain trustChain) {
                super(uri);
                this.trustChain = Objects.requireNonNull(trustChain);
                entityConfiguration = null;
        }


        /**
         * Returns the entity statement.
         *
         * @return The entity statement, {@code null} if a trust chain is specified.
         */
        public EntityConfiguration getEntityConfiguration() {
                return entityConfiguration;
        }


        /**
         * Returns the trust chain.
         *
         * @return The trust chain, {@code null} if an entity configuration is specified.
         */
        public TrustChain getTrustChain() {
                return trustChain;
        }


        @Override
        public HTTPRequest toHTTPRequest() {

                if (getEndpointURI() == null) {
                        throw new SerializeException("The endpoint URI is not specified");
                }

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, getEndpointURI());

                if (getEntityConfiguration() != null) {
                        httpRequest.setEntityContentType(EntityConfiguration.CONTENT_TYPE);
                        httpRequest.setBody(getEntityConfiguration().getSignedJWT().serialize());
                } else {
                        httpRequest.setEntityContentType(TrustChain.CONTENT_TYPE);
                        JSONArray jsonArray = new JSONArray();
                        jsonArray.addAll(getTrustChain().toSerializedJWTs());
                        httpRequest.setBody(jsonArray.toJSONString());
                }

                return httpRequest;
        }


        /**
         * Parses an explicit client registration request from the specified HTTP request.
         *
         * @param httpRequest The HTTP request. Must not be {@code null}.
         *
         * @return The explicit client registration request.
         *
         * @throws ParseException             If the HTTP request couldn't be parsed to an explicit
         *                                    client registration request.
         * @throws InvalidTrustChainException If the trust chain is illegal.
         */
        public static ExplicitClientRegistrationRequest parse(final HTTPRequest httpRequest)
                throws ParseException, InvalidTrustChainException {

                URI uri = httpRequest.getURI();
                httpRequest.ensureMethod(HTTPRequest.Method.POST);

                ContentType contentType = httpRequest.getEntityContentType();
                if (contentType == null) {
                        throw new ParseException("Missing HTTP Content-Type header");
                }

                if (EntityConfiguration.CONTENT_TYPE.equals(contentType)) {
                        return new ExplicitClientRegistrationRequest(
                                uri,
                                EntityConfiguration.parse(
                                        httpRequest.getBodyAsSignedJWT()
                                )
                        );
                } else if (TrustChain.CONTENT_TYPE.equals(contentType)) {
                        return new ExplicitClientRegistrationRequest(
                                uri,
                                TrustChain.parseSerialized(
                                        JSONArrayUtils.toStringList(
                                                httpRequest.getBodyAsJSONArray()
                                        )
                                )
                        );
                } else {
                        throw new ParseException(
                                "The HTTP Content-Type header must be " +
                                        EntityConfiguration.CONTENT_TYPE.getType() + " or " +
                                        TrustChain.CONTENT_TYPE.getType()
                        );
                }
        }
}
