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
import net.jcip.annotations.NotThreadSafe;

import java.util.List;
import java.util.Set;


/**
 * Single use trust chain retriever.
 *
 * <p>The retriever must be initialised before use:
 *
 * <ul>
 *     <li>With a set of one or more trust anchor entity configurations,
 *         {@see #initWithTrustAnchorEntityConfigurations}.
 *     <li>With a set of one or more trust anchor entity IDs,
 *         {@see #initWithTrustAnchorEntityIDs}.
 * </ul>
 *
 * <p>To retrieve the trust chains for a target entity, provide either a target
 * entity ID or an entity configuration:
 *
 * <ul>
 *     <li>With a target entity ID, {@see #retrieve(EntityID, EntityType)}.
 *     <li>With an entity configuration, {@see #retrieve(EntityConfiguration)}.
 * </ul>
 *
 * <p>Implementations are not considered thread-safe.
 */
@NotThreadSafe
public interface TrustChainRetriever {


	/**
	 * Initialises the trust chain retriever with the specified provided
	 * trust anchor entity configurations.
	 *
	 * @param trustAnchorECs The trust anchor entity configurations. Must
	 *                       contain at least one entity configuration.
	 * @param settings       The trust chain resolve settings. Must not be
	 *                       {@code null}.
	 */
	void initWithTrustAnchorEntityConfigurations(final Set<EntityConfiguration> trustAnchorECs,
	                                             final TrustChainResolveSettings settings);


	/**
	 * Initialises the trust chain retriever with the specified trust
	 * anchors.
	 *
	 * @param trustAnchors The trust anchors. Must contain at least one
	 *                     trust anchor.
	 * @param settings     The trust chain resolve settings. Must not be
	 *                     {@code null}.
	 */
	void initWithTrustAnchorEntityIDs(final Set<EntityID> trustAnchors,
	                                  final TrustChainResolveSettings settings);
	
	
	/**
	 * Fetches the trust chains for the specified target entity.
	 *
	 * @param target           The target entity ID. Must not be
	 *                         {@code null}.
	 * @param targetEntityType The expected type of the target entity,
	 *                         {@code null} if not specified. If the
	 *                         retrieved entity configuration of the
	 *                         target entity does support the specified
	 *                         entity type, an exception will be recorded
	 *                         and an empty trust chain set will be
	 *                         returned.
	 *
	 * @return The fetched trust chains, empty set if none could be
	 *         retrieved.
	 *
	 * @throws UnsupportedEntityTypeException If the retrieved
	 *                                        configuration of the target
	 *                                        entity does not support the
	 *                                        specified entity type.
	 */
	TrustChainSet retrieve(final EntityID target,
			       final EntityType targetEntityType)
		throws UnsupportedEntityTypeException;
	
	
	/**
	 * Fetches the trust chains for the specified target entity.
	 *
	 * @param entityConfiguration The configuration of the target entity.
	 *                            Must not be {@code null}.
	 *
	 * @return The fetched trust chains, empty set if none could be
	 *         retrieved.
	 */
	TrustChainSet retrieve(final EntityConfiguration entityConfiguration);
	
	
	/**
	 * Returns the collected exceptions during the last retrieval. The map
	 * is cleared at the start of each new retrieval.
	 *
	 * @return The collected exceptions, empty list if none.
	 */
	List<Throwable> getCollectedExceptions();
}
