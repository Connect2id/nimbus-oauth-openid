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


import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.WellKnownPathComposeStrategy;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPRequestSender;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.api.EntityConfigurationRequest;
import com.nimbusds.openid.federation.sdk.api.EntityConfigurationResponse;
import com.nimbusds.openid.federation.sdk.api.SubordinateStatementRequest;
import com.nimbusds.openid.federation.sdk.api.SubordinateStatementResponse;

import java.io.IOException;
import java.net.URI;
import java.util.Objects;
import java.util.function.Supplier;


/**
 * The default entity statement retriever for resolving trust chains. Supports the
 * {@link WellKnownPathComposeStrategy#POSTFIX postfix} and
 * {@link WellKnownPathComposeStrategy#INFIX infix} well-known path composition strategies.
 */
public class DefaultEntityStatementRetriever implements EntityStatementRetriever {


        /**
         * The HTTP connect timeout in milliseconds.
         */
        private final int httpConnectTimeoutMs;


        /**
         * The HTTP read timeout in milliseconds.
         */
        private final int httpReadTimeoutMs;


        /**
         * The default HTTP connect timeout in milliseconds.
         */
        public static final int DEFAULT_HTTP_CONNECT_TIMEOUT_MS = 1000;


        /**
         * The default HTTP read timeout in milliseconds.
         */
        public static final int DEFAULT_HTTP_READ_TIMEOUT_MS = 1000;


        private final HTTPRequestSender httpRequestSender;


        /**
         * Creates a new entity statement retriever using the default HTTP timeout settings.
         */
        public DefaultEntityStatementRetriever() {
                this(DEFAULT_HTTP_CONNECT_TIMEOUT_MS, DEFAULT_HTTP_READ_TIMEOUT_MS);
        }


        /**
         * Creates a new entity statement retriever.
         *
         * @param httpConnectTimeoutMs The HTTP connect timeout in milliseconds, zero means timeout
         *                             determined by the underlying HTTP client.
         * @param httpReadTimeoutMs    The HTTP read timeout in milliseconds, zero means timeout
         *                             determined by the underlying HTTP client.
         */
        public DefaultEntityStatementRetriever(final int httpConnectTimeoutMs,
                                               final int httpReadTimeoutMs) {
                this.httpConnectTimeoutMs = httpConnectTimeoutMs;
                this.httpReadTimeoutMs = httpReadTimeoutMs;
                httpRequestSender = null;
        }


        /**
         * Creates a new entity statement retriever.
         *
         * @param httpRequestSender The HTTP request sender to use. Must not be {@code null}.
         */
        public DefaultEntityStatementRetriever(final HTTPRequestSender httpRequestSender) {
                this.httpRequestSender = Objects.requireNonNull(httpRequestSender);
                httpConnectTimeoutMs = 0;
                httpReadTimeoutMs = 0;
        }


        /**
         * Returns the configured HTTP connect timeout.
         *
         * @return The configured HTTP connect timeout in milliseconds, zero means timeout
         * determined by the underlying HTTP client.
         */
        public int getHTTPConnectTimeout() {
                return httpConnectTimeoutMs;
        }


        /**
         * Returns the configured HTTP read timeout.
         *
         * @return The configured HTTP read timeout in milliseconds, zero means timeout determined
         * by the underlying HTTP client.
         */
        public int getHTTPReadTimeout() {
                return httpReadTimeoutMs;
        }


        void applyTimeouts(final HTTPRequest httpRequest) {
                httpRequest.setConnectTimeout(httpConnectTimeoutMs);
                httpRequest.setReadTimeout(httpReadTimeoutMs);
        }


        @Override
        public EntityConfiguration fetchEntityConfiguration(final EntityID target)
                throws IOException {

                EntityConfigurationRequest request = new EntityConfigurationRequest(target);
                HTTPRequest httpRequest = request.toHTTPRequest();
                applyTimeouts(httpRequest);

                HTTPResponse httpResponse;
                try {
                        if (httpRequestSender != null) {
                                httpResponse = httpRequest.send(httpRequestSender);
                        } else {
                                httpResponse = httpRequest.send();
                        }
                } catch (IOException e) {
                        throw new IOException("Couldn't fetch entity configuration for " + httpRequest.getURL() + ": " + e.getMessage(), e);
                }

                EntityConfigurationResponse response;
                try {
                        response = EntityConfigurationResponse.parse(httpResponse);
                } catch (ParseException e) {
                        throw new IOException("Invalid entity configuration response from " + httpRequest.getURL() + ": " + e.getMessage(), e);
                }

                if (!response.indicatesSuccess()) {
                        ErrorObject errorObject = response.toErrorResponse().getErrorObject();
                        throw new IOException("Entity configuration error response from " + httpRequest.getURL() + ": " +
                                                      errorObject.getHTTPStatusCode() +
                                                      (errorObject.getCode() != null ? " " + errorObject.getCode() : ""));
                }

                EntityConfiguration entityConfiguration = response.toSuccessResponse().getStatement();

                if (!entityConfiguration.getClaimsSet().getIssuerEntityID()
                                        .equals(entityConfiguration.getClaimsSet().getSubjectEntityID())) {
                        throw new IOException("Entity configuration issuer must be equal to subject");
                }

                if (!target.equals(entityConfiguration.getClaimsSet().getSubjectEntityID())) {
                        throw new IOException("Entity configuration subject does not match expected target");
                }

                return entityConfiguration;
        }


        @Override
        public SubordinateStatement fetchSubordinateStatement(final EntityID issuer,
                                                              final Supplier<URI> fetchEndpointResolver,
                                                              final EntityID subject)
                throws IOException {

                URI fetchEndpoint = fetchEndpointResolver.get();
                if (fetchEndpoint == null) {
                        throw new IOException("Couldn't resolve fetch endpoint");
                }

                SubordinateStatementRequest request = new SubordinateStatementRequest(fetchEndpoint, subject);
                HTTPRequest httpRequest = request.toHTTPRequest();
                applyTimeouts(httpRequest);

                HTTPResponse httpResponse;
                try {
                        httpResponse = httpRequest.send();
                } catch (IOException e) {
                        throw new IOException("Couldn't fetch subordinate statement from " + fetchEndpoint + ": " + e.getMessage(), e);
                }

                SubordinateStatementResponse response;
                try {
                        response = SubordinateStatementResponse.parse(httpResponse);
                } catch (ParseException e) {
                        throw new IOException("Invalid subordinate statement response from " + fetchEndpoint + ": " + e.getMessage(), e);
                }

                if (!response.indicatesSuccess()) {
                        ErrorObject errorObject = response.toErrorResponse().getErrorObject();
                        throw new IOException("Subordinate statement error response from " + fetchEndpoint + ": " +
                                                      errorObject.getHTTPStatusCode() +
                                                      (errorObject.getCode() != null ? " " + errorObject.getCode() : ""));
                }

                SubordinateStatement subordinateStatement = response.toSuccessResponse().getStatement();

                if (!issuer.equals(subordinateStatement.getClaimsSet().getIssuerEntityID())) {
                        throw new IOException("Subordinate statement issuer does not match expected issuer");
                }

                if (!subject.equals(subordinateStatement.getClaimsSet().getSubjectEntityID())) {
                        throw new IOException("Subordinate statement subject does not match expected subject");
                }

                return subordinateStatement;
        }
}
