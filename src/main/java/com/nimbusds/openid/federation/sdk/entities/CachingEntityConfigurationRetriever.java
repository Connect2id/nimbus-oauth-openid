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


import com.nimbusds.oauth2.sdk.util.cache.Cache;

import java.io.IOException;
import java.util.Objects;


/**
 * Entity configuration retriever decorated with caching.
 */
public class CachingEntityConfigurationRetriever implements EntityConfigurationRetriever {


        /**
         * Entity configuration retriever.
         */
        private final EntityConfigurationRetriever retriever;


        /**
         * Optional cache for entity configurations, {@code null} if caching is
         * disabled.
         */
        private final Cache<EntityID, EntityConfiguration> cache;


        /**
         * Creates a new caching entity configuration retriever.
         *
         * @param retriever The underlying entity configuration retriever. Must
         *                  not be {@code null}.
         * @param cache     The optional cache for entity configurations,
         *                  {@code null} if caching is disabled.
         */
        public CachingEntityConfigurationRetriever(final EntityConfigurationRetriever retriever,
                                                   final Cache<EntityID, EntityConfiguration> cache) {
                this.retriever = Objects.requireNonNull(retriever);
                this.cache = cache;
        }


        @Override
        public EntityConfiguration fetchEntityConfiguration(final EntityID target)
                throws IOException {

                if (cache != null) {
                        EntityConfiguration cached = cache.get(target);
                        if (cached != null) {
                                return cached;
                        }
                }

                EntityConfiguration ec = retriever.fetchEntityConfiguration(target);

                if (! target.equals(ec.getClaimsSet().getSubjectEntityID())) {
                        throw new IOException("Unexpected entity configuration subject / issuer");
                }

                if (cache != null) {
                        cache.put(target, ec, ec.getClaimsSet().getExpirationTime());
                }

                return ec;
        }


        /**
         * Gets the cached entity configuration, if available.
         *
         * @param target The entity ID. Must not be {@code null}.
         *
         * @return The cached entity configuration, or {@code null} if not
         *         available.
         */
        public EntityConfiguration getCachedEntityConfiguration(final EntityID target) {
                return cache != null ? cache.get(target) : null;
        }
}
