/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk;


import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;

import java.net.URI;
import java.util.Collections;
import java.util.List;


/**
 * Abstract request with optional client authentication. Supports more than one client
 * authentication method, for deployments that allow migration of the authentication methods for a
 * client, for example, from {@code client_secret_basic} to {@code private_key_jwt}.
 * <p>Client authentication methods:
 * <ul>
 *     <li>{@link com.nimbusds.oauth2.sdk.auth.ClientSecretBasic client_secret_basic}
 *     <li>{@link com.nimbusds.oauth2.sdk.auth.ClientSecretPost client_secret_post}
 *     <li>{@link com.nimbusds.oauth2.sdk.auth.ClientSecretJWT client_secret_jwt}
 *     <li>{@link com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT private_key_jwt}
 *     <li>{@link com.nimbusds.oauth2.sdk.auth.SelfSignedTLSClientAuthentication self_signed_tls_client_auth}
 *     <li>{@link com.nimbusds.oauth2.sdk.auth.PKITLSClientAuthentication tls_client_auth}
 * </ul>
 */
public abstract class AbstractOptionallyAuthenticatedRequest extends AbstractRequest {


        /**
         * The client authentication candidates, null if none.
         */
        private final List<ClientAuthentication> clientAuth;


        /**
         * Creates a new abstract request with optional client authentication.
         *
         * @param endpoint   The URI of the endpoint. May be {@code null} if the
         *                   {@link #toHTTPRequest} method is not going to be used.
         * @param clientAuth The client authentication, {@code null} if none.
         */
        protected AbstractOptionallyAuthenticatedRequest(final URI endpoint,
                                                         final ClientAuthentication clientAuth) {
                this(endpoint, clientAuth != null ? Collections.singletonList(clientAuth) : null);
        }


        /**
         * Creates a new abstract request with optional client authentication candidates.
         *
         * @param endpoint             The URI of the endpoint. May be {@code null} if the
         *                             {@link #toHTTPRequest} method is not going to be used.
         * @param clientAuthCandidates The client authentication candidates, {@code null} if none.
         */
        public AbstractOptionallyAuthenticatedRequest(final URI endpoint,
                                                      final List<ClientAuthentication> clientAuthCandidates) {
                super(endpoint);
                this.clientAuth = clientAuthCandidates;
        }


        /**
         * Returns the client authentication.
         *
         * @return The client authentication, {@code null} if none.
         */
        public ClientAuthentication getClientAuthentication() {
                return clientAuth != null && !clientAuth.isEmpty() ? clientAuth.get(0) : null;
        }


        /**
         * Returns the client authentication candidates. This method is intended for deployments
         * that allow migration of the authentication methods for a client, for example from
         * {@code client_secret_basic} to {@code private_key_jwt}.
         *
         * @return The client authentication candidates, empty list if none.
         */
        public List<ClientAuthentication> getClientAuthenticationCandidates() {
                return clientAuth;
        }
}
