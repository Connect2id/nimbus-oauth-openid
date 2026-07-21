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


import java.io.IOException;
import java.net.URI;
import java.util.function.Supplier;


/**
 * Subordinate statement retriever.
 */
public interface SubordinateStatementRetriever {


        /**
         * Fetches a subordinate statement.
         *
         * @param issuer                The issuer of the subordinate statement. Must not be
         *                              {@code null}.
         * @param fetchEndpointResolver Resolves the federation fetch endpoint. Returns {@code null}
         *                              if the endpoint cannot be resolved. Must not be
         *                              {@code null}.
         * @param subject               The subordinate statement subject. Must not be
         *                              {@code null}.
         *
         * @return The subordinate statement.
         *
         * @throws IOException If fetching failed.
         */
        SubordinateStatement fetchSubordinateStatement(final EntityID issuer,
                                                       final Supplier<URI> fetchEndpointResolver,
                                                       final EntityID subject)
                throws IOException;
}
