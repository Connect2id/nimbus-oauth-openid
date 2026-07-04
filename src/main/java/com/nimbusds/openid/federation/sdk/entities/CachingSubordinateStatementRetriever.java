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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.oauth2.sdk.util.cache.Cache;
import com.nimbusds.oauth2.sdk.util.store.Store;

import java.io.IOException;
import java.net.URI;
import java.util.Objects;
import java.util.function.Supplier;


/**
 * Caching subordinate statement retriever.
 */
public class CachingSubordinateStatementRetriever implements SubordinateStatementRetriever {


        /**
         * Subordinate statement retriever.
         */
        private final SubordinateStatementRetriever retriever;


        /**
         * Optional cache for subordinate statements, {@code null} if caching
         * is disabled.
         */
        private final Cache<Pair<Issuer, Subject>, SubordinateStatement> cache;


        /**
         * Optional store of federation fetch endpoint URIs, keyed by issuer,
         * {@code null} if storing is disabled.
         */
        private final Store<EntityID, URI> fetchEndpointStore;


        /**
         * Creates a new caching subordinate statement retriever.
         *
         * @param retriever          The subordinate statement retriever. Must
         *                           not be {@code null}.
         * @param cache              Optional cache for subordinate statements,
         *                           {@code null} if caching is disabled.
         * @param fetchEndpointStore Optional store of federation fetch
         *                           endpoint URIs, keyed by issuer,
         *                           {@code null} if storing is disabled.
         */
        public CachingSubordinateStatementRetriever(final SubordinateStatementRetriever retriever,
                                                    final Cache<Pair<Issuer, Subject>, SubordinateStatement> cache,
                                                    final Store<EntityID, URI> fetchEndpointStore) {
                this.retriever = Objects.requireNonNull(retriever);
                this.cache = cache;
                this.fetchEndpointStore = fetchEndpointStore;
        }


        @Override
        public SubordinateStatement fetchSubordinateStatement(final EntityID issuer,
                                                              final URI fetchEndpoint,
                                                              final EntityID subject)
                throws IOException {

                if (cache != null) {
                        SubordinateStatement cached = cache.get(cacheKey(issuer, subject));
                        if (cached != null) {
                                return cached;
                        }
                }

                return fetchAtEndpoint(issuer, fetchEndpoint, subject);
        }


        /**
         * Fetches a subordinate statement.
         *
         * @param issuer                The issuer of the subordinate
         *                              statement. Must not be {@code null}.
         * @param fetchEndpointResolver Resolves the federation fetch endpoint.
         *                              Must not be {@code null}.
         * @param subject               The subordinate statement subject. Must
         *                              not be {@code null}.
         *
         * @return The subordinate statement.
         *
         * @throws IOException If fetching failed.
         */
        public SubordinateStatement fetchSubordinateStatement(final EntityID issuer,
                                                              final Supplier<URI> fetchEndpointResolver,
                                                              final EntityID subject)
                throws IOException {

                SubordinateStatement ss = fetchFromStore(issuer, subject);
                if (ss != null) {
                        return ss;
                }

                URI fetchEndpoint = fetchEndpointResolver.get();
                if (fetchEndpoint == null) {
                        throw new IOException("Failed to resolve fetch endpoint");
                }

                return fetchAtEndpoint(issuer, fetchEndpoint, subject);
        }


        /**
         * Returns a cached subordinate statement or fetches one using a stored
         * fetch endpoint. Returns {@code null} if the subordinate statement
         * cache missed and no stored endpoint is available or the fetch from
         * it failed.
         *
         * @param issuer  The issuer of the subordinate statement. Must not be
         *                {@code null}.
         * @param subject The subordinate statement subject. Must not be
         *                {@code null}.
         *
         * @return The subordinate statement.
         *
         * @throws IOException If fetching failed.
         */
        private SubordinateStatement fetchFromStore(final EntityID issuer, final EntityID subject)
                throws IOException {

                if (cache != null) {
                        SubordinateStatement cached = cache.get(cacheKey(issuer, subject));
                        if (cached != null) {
                                return cached;
                        }
                }

                URI storedFetchEndpoint = getStoredFetchEndpoint(issuer);
                if (storedFetchEndpoint == null) {
                        return null;
                }

                return fetchAtEndpoint(issuer, storedFetchEndpoint, subject);
        }


        /**
         * Fetches a subordinate statement from the specified federation fetch
         * endpoint and updates the optional fetch endpoint store and
         * subordinate statement cache.
         *
         * @param issuer         The issuer of the subordinate statement. Must
         *                       not be {@code null}.
         * @param fetchEndpoint  The federation fetch endpoint. Must not be
         *                       {@code null}.
         * @param subject        The subordinate statement subject. Must not be
         *                       {@code null}.
         *
         * @return The subordinate statement.
         *
         * @throws IOException If fetching failed.
         */
        private SubordinateStatement fetchAtEndpoint(final EntityID issuer,
                                                     final URI fetchEndpoint,
                                                     final EntityID subject)
                throws IOException {

                SubordinateStatement ss = retriever.fetchSubordinateStatement(issuer, fetchEndpoint, subject);

                if (! issuer.equals(ss.getClaimsSet().getIssuerEntityID())) {
                        throw new IOException("Unexpected subordinate statement issuer");
                }
                if (! subject.equals(ss.getClaimsSet().getSubjectEntityID())) {
                        throw new IOException("Unexpected subordinate statement subject");
                }

                storeFetchEndpoint(issuer, fetchEndpoint);

                if (cache != null) {
                        cache.put(cacheKey(issuer, subject), ss, ss.getClaimsSet().getExpirationTime());
                }

                return ss;
        }


        /**
         * Returns a cache key for the specified issuer and subject.
         */
        private static Pair<Issuer, Subject> cacheKey(final EntityID issuer, final EntityID subject) {

                return new Pair<>(new Issuer(issuer.getValue()), new Subject(subject.getValue()));
        }


        private URI getStoredFetchEndpoint(final EntityID authority) {

                if (fetchEndpointStore == null) {
                        return null;
                }
                return fetchEndpointStore.get(authority);
        }


        private void storeFetchEndpoint(final EntityID authority, final URI fetchEndpoint) {

                if (fetchEndpointStore != null && fetchEndpoint != null) {
                        fetchEndpointStore.put(authority, fetchEndpoint);
                }
        }
}
