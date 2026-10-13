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

package com.nimbusds.openid.federation.sdk.trust;


import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.UnsupportedEntityTypeException;
import net.jcip.annotations.ThreadSafe;

import java.util.Collections;
import java.util.Set;
import java.util.function.Consumer;


/**
 * Trust chain retriever.
 * <p>The retriever must be initialised once before use:
 * <ul>
 *     <li>With a set of one or more trust anchor entity configurations,
 *         {@see #initWithTrustAnchorEntityConfigurations}.
 *     <li>With a set of one or more trust anchor entity IDs,
 *         {@see #initWithTrustAnchorEntityIDs}.
 * </ul>
 * <p>To retrieve the trust chains for a target entity, provide either a target
 * entity ID or an entity configuration:
 * <ul>
 *     <li>With a target entity ID, {@see #retrieve(EntityID, Set, Consumer)} or
 *         {@see #retrieve(EntityID, EntityType, Consumer)}.
 *     <li>With an entity configuration, {@see #retrieve(EntityConfiguration, Consumer)}.
 * </ul>
 * <p>Implementations of the {@link #retrieve} methods must be thread-safe.
 */
@ThreadSafe
public interface TrustChainRetriever {


        /**
         * Initialises the trust chain retriever with the specified provided trust anchor entity
         * configurations. Must be called exactly once before retrieval.
         *
         * @param trustAnchorECs The trust anchor entity configurations. Must contain at least one
         *                       entity configuration.
         * @param settings       The trust chain retriever settings. Must not be {@code null}.
         *
         * @throws IllegalStateException If this retriever has already been initialised.
         */
        void initWithTrustAnchorEntityConfigurations(final Set<EntityConfiguration> trustAnchorECs,
                                                     final TrustChainRetrieverSettings settings);


        /**
         * Initialises the trust chain retriever with the specified trust anchors. Must be called
         * exactly once before retrieval.
         *
         * @param trustAnchors The trust anchors. Must contain at least one trust anchor.
         * @param settings     The trust chain retriever settings. Must not be {@code null}.
         *
         * @throws IllegalStateException If this retriever has already been initialised.
         */
        void initWithTrustAnchorEntityIDs(final Set<EntityID> trustAnchors,
                                          final TrustChainRetrieverSettings settings);


        /**
         * Fetches the trust chains for the specified target entity.
         *
         * @param target               The target entity ID. Must not be {@code null}.
         * @param targetEntityTypes    The expected entity types of the target. The entity types
         *                             are treated as alternatives: the target is only required
         *                             to support at least one of them. If {@code null} or empty,
         *                             an entity type is not specified.
         * @param exceptionAccumulator Accumulates exceptions encountered during trust chain
         *                             retrieval. May be {@code null}.
         *
         * @return The fetched trust chains, empty set if none could be retrieved.
         *
         * @throws UnsupportedEntityTypeException If the retrieved configuration of the target
         *                                        entity does not support any of the specified
         *                                        entity types.
         */
        TrustChainSet retrieve(final EntityID target,
                               final Set<EntityType> targetEntityTypes,
                               final Consumer<Throwable> exceptionAccumulator)
                throws UnsupportedEntityTypeException;


        /**
         * Fetches the trust chains for the specified target entity.
         *
         * @param target               The target entity ID. Must not be {@code null}.
         * @param targetEntityType     The expected type of the target entity, {@code null} if not
         *                             specified.
         * @param exceptionAccumulator Accumulates exceptions encountered during trust chain
         *                             retrieval. May be {@code null}.
         *
         * @return The fetched trust chains, empty set if none could be retrieved.
         *
         * @throws UnsupportedEntityTypeException If the retrieved configuration of the target
         *                                        entity does not support the specified entity
         *                                        type.
         */
        default TrustChainSet retrieve(final EntityID target,
                               final EntityType targetEntityType,
                               final Consumer<Throwable> exceptionAccumulator)
                throws UnsupportedEntityTypeException {

                if (targetEntityType != null) {
                        return retrieve(target,
                                        Collections.singleton(targetEntityType),
                                        exceptionAccumulator);
                } else {
                        return retrieve(target,
                                        (Set<EntityType>) null,
                                        exceptionAccumulator);
                }
        }


        /**
         * Fetches the trust chains for the specified target entity.
         *
         * @param entityConfiguration  The configuration of the target entity. Must not be
         *                             {@code null}.
         * @param exceptionAccumulator Accumulates exceptions encountered during trust chain
         *                             retrieval. May be {@code null}.
         *
         * @return The fetched trust chains, empty set if none could be retrieved.
         */
        TrustChainSet retrieve(final EntityConfiguration entityConfiguration,
                               final Consumer<Throwable> exceptionAccumulator);
}
