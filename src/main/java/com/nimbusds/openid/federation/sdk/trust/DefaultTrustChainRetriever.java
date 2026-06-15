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


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.federation.sdk.entities.*;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;


/**
 * The default trust chain retriever.
 */
class DefaultTrustChainRetriever implements TrustChainRetriever {


	/**
	 * The entity statement retriever.
	 */
	private final EntityStatementRetriever retriever;


	/**
	 * The configured trust anchors, empty if trust anchor entity
	 * configurations are provided.
	 */
	private final Set<EntityID> trustAnchorIDs = new HashSet<>();


	/**
	 * The trust chain resolve settings. Make sure it is always defined.
	 */
	private TrustChainResolveSettings settings = TrustChainResolveSettings.DEFAULT;


	/**
	 * The trust anchor entity configurations, keyed by trust anchor entity
	 * ID. Either provided at initialisation or fetched during the
	 * retrieval.
	 */
	private final ConcurrentMap<EntityID, EntityConfiguration> trustAnchorECs = new ConcurrentHashMap<>();


	/**
	 * The trust anchor entity configurations provided at initialisation via
	 * {@link #initWithTrustAnchorEntityConfigurations}, keyed by trust
	 * anchor entity ID. Empty if the retriever was initialised with trust
	 * anchor entity IDs. Used to re-seed {@link #trustAnchorECs} at the
	 * start of each retrieval and as the source for provided trust anchors
	 * during the walk (so they don't need to be fetched).
	 */
	private final Map<EntityID, EntityConfiguration> providedTrustAnchorECs = new HashMap<>();


	/**
	 * Collected exceptions during the retrieval.
	 */
	private final List<Throwable> collectedExceptions = new LinkedList<>();

	
	/**
	 * Creates a new trust chain retriever.
	 *
	 * @param retriever The entity statement retriever. Must not be
	 *                  {@code null}.
	 */
	DefaultTrustChainRetriever(final EntityStatementRetriever retriever) {
		this.retriever = Objects.requireNonNull(retriever);
	}


	@Override
	public void initWithTrustAnchorEntityIDs(final Set<EntityID> trustAnchors, final TrustChainResolveSettings settings) {
		if (CollectionUtils.isEmpty(trustAnchors)) {
			throw new IllegalArgumentException("The trust anchors must not be empty");
		}
		this.settings = Objects.requireNonNull(settings);
		this.trustAnchorIDs.clear();
		this.trustAnchorIDs.addAll(trustAnchors);
		this.providedTrustAnchorECs.clear();
		this.trustAnchorECs.clear();
	}


	@Override
	public void initWithTrustAnchorEntityConfigurations(final Set<EntityConfiguration> trustAnchorECs, final TrustChainResolveSettings settings) {
		if (CollectionUtils.isEmpty(trustAnchorECs)) {
			throw new IllegalArgumentException("The trust anchor entity configurations must not be empty");
		}
		this.trustAnchorIDs.clear();
		this.providedTrustAnchorECs.clear();
		this.trustAnchorECs.clear();
		for (EntityConfiguration ec: trustAnchorECs) {
			EntityID anchorID = ec.getClaimsSet().getSubjectEntityID();
			this.trustAnchorIDs.add(anchorID);
			this.providedTrustAnchorECs.put(anchorID, ec);
			this.trustAnchorECs.put(anchorID, ec);
		}
		this.settings = Objects.requireNonNull(settings);
	}
	
	
	@Override
	public TrustChainSet retrieve(final EntityID target,
				      final EntityType targetEntityType)
		throws UnsupportedEntityTypeException {

		collectedExceptions.clear();
		
		EntityConfiguration targetEC;
		try {
			targetEC = retriever.fetchEntityConfiguration(target);
		} catch (ResolveException e) {
			collectedExceptions.add(e);
			return new TrustChainSet();
		}
		
		if (targetEntityType != null) {
			// Target entity must support the specified entity type
			if (targetEC.getClaimsSet().getMetadata(targetEntityType) == null) {
				throw new UnsupportedEntityTypeException("Entity " + target + " is not " + targetEntityType.getValue());
			}
		}
		
		return retrieve(targetEC);
	}
	
	
	@Override
	public TrustChainSet retrieve(final EntityConfiguration entityConfiguration) {
		
		collectedExceptions.clear();
		resetTrustAnchorECs();
		
		if (prunesByTrustAnchorHints(entityConfiguration)) {
			// Soft config: the target's trust_anchor_hints don't include any
			// configured trust anchor, so no chain to one can be built
			collectedExceptions.add(new ResolveException("Entity " + entityConfiguration.getClaimsSet().getSubjectEntityID() + " trust_anchor_hints don't include a configured trust anchor"));
			return new TrustChainSet();
		}
		
		List<EntityID> authorityHints = entityConfiguration.getClaimsSet().getAuthorityHints();
		
		if (CollectionUtils.isEmpty(authorityHints)) {
			// Dead end
			collectedExceptions.add(new ResolveException("Entity " + entityConfiguration.getClaimsSet().getSubjectEntityID() + " has no authority_hints"));
			return new TrustChainSet();
		} else if (authorityHints.size() > settings.getMaxAuthorityHints()) {
			// Too many URLs to follow in authority_hints
			collectedExceptions.add(new ResolveException("Too many authority_hints for " + entityConfiguration.getClaimsSet().getSubjectEntityID() + ": " + authorityHints.size()));
			return new TrustChainSet();
		}
		
		EntityID subject;
		try {
			subject = EntityID.parse(entityConfiguration.getClaimsSet().getSubject());
		} catch (ParseException e) {
			collectedExceptions.add(new ResolveException("Entity " + entityConfiguration.getClaimsSet().getSubjectEntityID() + " subject is illegal: " + e.getMessage(), e));
			return new TrustChainSet();
		}
		
		// Track the entities already on the path (starting with the trust
		// chain subject) to detect and break authority_hints loops
		Set<EntityID> pathEntities = new HashSet<>();
		pathEntities.add(subject);

		Set<AnchoredSubordinateStatementChain> anchoredChains = fetchStatementsFromAuthorities(subject,
				authorityHints, trustAnchorIDs, pathEntities, Collections.emptyList());
		
		TrustChainSet trustChains = new TrustChainSet();
		for (AnchoredSubordinateStatementChain chain: anchoredChains) {
			trustChains.add(new TrustChain(entityConfiguration, chain.getSubordinateStatements(), chain.getTrustAnchorEntityConfiguration()));
		}
		
		return trustChains;
	}


	/**
	 * Re-seeds the working trust anchor entity configurations map with the
	 * configurations provided at initialisation (if any), discarding any
	 * entity configurations fetched during a previous retrieval. Provided
	 * trust anchor ECs are thus preserved across retrievals.
	 */
	private void resetTrustAnchorECs() {
		trustAnchorECs.clear();
		trustAnchorECs.putAll(providedTrustAnchorECs);
	}


	/**
	 * Returns {@code true} if early stopping on a {@code trust_anchor_hints}
	 * mismatch is enabled (see
	 * {@link TrustChainResolveSettings#isStopOnNoMatchingTrustAnchorHints}) and
	 * the given entity declares {@code trust_anchor_hints} (OpenID Federation
	 * 1.0, section 3.1.2) none of which is a configured trust anchor. In that
	 * case a trust chain continuing through the entity cannot reach a
	 * configured trust anchor and the branch may be pruned.
	 *
	 * <p>The {@code trust_anchor_hints} claim is optional; if it is absent no
	 * conclusion can be drawn and {@code false} is returned.
	 *
	 * @param ec The entity configuration to check. Must not be {@code null}.
	 *
	 * @return {@code true} to stop traversing the chain through the entity.
	 */
	private boolean prunesByTrustAnchorHints(final EntityConfiguration ec) {
		
		if (! settings.isStopOnNoMatchingTrustAnchorHints()) {
			return false;
		}
		
		List<EntityID> trustAnchorHints = ec.getClaimsSet().getTrustAnchorHints();
		if (CollectionUtils.isEmpty(trustAnchorHints)) {
			// trust_anchor_hints is optional - absent means no conclusion
			return false;
		}
		
		// Prune only if none of the declared hints is a configured trust anchor
		return Collections.disjoint(trustAnchorHints, trustAnchorIDs);
	}
	
	
	/**
	 * Fetches the subordinate statement(s) about the given subject from
	 * its authorities.
	 *
	 * @param subject      The subject entity. Must not be {@code null}.
	 * @param authorities  The authorities from which to fetch subordinate
	 *                     statements about the subject. Must contain at
	 *                     least one.
	 * @param trustAnchors The configured trust anchors. Immutable. Must
	 *                     contain at least one.
	 * @param pathEntities The entity IDs already on the current path, from
	 *                     the trust chain subject up to (and including) the
	 *                     subject of this call. Used to detect and break
	 *                     {@code authority_hints} loops. Must not be
	 *                     {@code null}.
	 * @param partialChain The current partial (non-anchored) subordinate
	 *                     statement chains where newly fetched matching
	 *                     subordinate statements can be appended. Empty on
	 *                     the first iteration. Must not be {@code null}.
	 *
	 * @return The anchored subordinate statement chains.
	 */
	private Set<AnchoredSubordinateStatementChain> fetchStatementsFromAuthorities(final EntityID subject,
									              final List<EntityID> authorities,
									              final Set<EntityID> trustAnchors,
									              final Set<EntityID> pathEntities,
									              final List<SubordinateStatement> partialChain) {
		
		// Number of updated chains equals number of authority_hints
		Set<List<SubordinateStatement>> updatedChains = new HashSet<>();
		
		// The authority hints of the superior(s), keyed by superior entity ID
		Map<EntityID,List<EntityID>> authorityHintsOfSuperiors = new HashMap<>();

		final Date now = new Date();
		
		for (EntityID authority: authorities) {

			// For each authority hint:
			
			if (authority == null) {
				continue; // skip
			}
			
			if (pathEntities.contains(authority)) {
				// OpenID Federation 1.0, section 10.1: if a loop is detected, the
				// authority hint that led to it must not be used
				collectedExceptions.add(new ResolveException(
						"Loop detected in authority_hints at " + authority));
				continue;
			}

			if (partialChain.size() >= settings.getMaxPathLength()) {
				collectedExceptions.add(new ResolveException("Reached max number of intermediates in chain at " + subject));
				continue;
			}

			// Use a provided trust anchor entity configuration if available,
			// otherwise fetch it
			EntityConfiguration superiorEC = providedTrustAnchorECs.get(authority);
			if (superiorEC == null) {
				try {
					superiorEC = retriever.fetchEntityConfiguration(authority);
				} catch (ResolveException e) {
					collectedExceptions.add(new ResolveException("Couldn't fetch entity configuration from " + authority + ": " + e.getMessage(), e));
					continue;
				}
			}

			if (superiorEC.getClaimsSet().isExpired(now)) {
				collectedExceptions.add(new ResolveException("Entity configuration is expired: " + authority));
				continue;
			}

			List<EntityID> authorityHints = superiorEC.getClaimsSet().getAuthorityHints();
			if (CollectionUtils.isNotEmpty(authorityHints) && authorityHints.size() > settings.getMaxAuthorityHints()) {
				// Too many URLs to follow in authority_hints
				collectedExceptions.add(new ResolveException("Too many authority_hints for " + authority + ": " + authorityHints.size()));
				continue;
			}
			authorityHintsOfSuperiors.put(authority, authorityHints);
			
			if (trustAnchors.contains(superiorEC.getClaimsSet().getSubjectEntityID())) {
				// Reached superior that is a trust anchor, store its EC and JWK set
				trustAnchorECs.put(superiorEC.getClaimsSet().getSubjectEntityID(), superiorEC);
			} else if (prunesByTrustAnchorHints(superiorEC)) {
				// Soft config: the superior (an intermediate) declares
				// trust_anchor_hints none of which is a configured trust
				// anchor, so a chain continuing up through it cannot reach one -
				// prune this branch before fetching its subordinate statement
				collectedExceptions.add(new ResolveException("Aborting chain at " + authority + ": its trust_anchor_hints don't include a configured trust anchor"));
				continue;
			}
			
			JSONObject metadataJSONObject = superiorEC.getClaimsSet().getMetadata(EntityType.FEDERATION_ENTITY);
			if (metadataJSONObject == null) {
				collectedExceptions.add(new ResolveException("No federation entity metadata for " + authority));
				continue;
			}

			ReadOnlyFederationEntityMetadata authorityMetadata;
			try {
				authorityMetadata = FederationEntityMetadata.parse(metadataJSONObject);
			} catch (ParseException e) {
				collectedExceptions.add(new ResolveException("Invalid federation entity metadata for " + authority + ": " + e.getMessage(), e));
				continue;
			}
			
			URI fetchEndpointURI = authorityMetadata.getFetchEndpointURI();
			if (fetchEndpointURI == null) {
				collectedExceptions.add(new ResolveException("No federation_fetch_endpoint in metadata for " + authority));
				continue;
			}
			
			SubordinateStatement subordinateStatement;
			try {
				subordinateStatement = retriever.fetchSubordinateStatement(
					fetchEndpointURI,
					subject);
			} catch (ResolveException e) {
				collectedExceptions.add(new ResolveException("Couldn't fetch subordinate statement from " + fetchEndpointURI + ": " + e.getMessage(), e));
				continue;
			}

			if (subordinateStatement.getClaimsSet().isExpired(now)) {
				collectedExceptions.add(new ResolveException("Subordinate statement is expired: " + authority));
				continue;
			}

			if (!subordinateStatement.getClaimsSet().isWithinValidityWindow(now)) {
				collectedExceptions.add(new ResolveException("Subordinate statement is not within its validity window: " + authority));
				continue;
			}
			
			List<SubordinateStatement> updatedChain = new LinkedList<>(partialChain);
			updatedChain.add(subordinateStatement);
			updatedChains.add(Collections.unmodifiableList(updatedChain));
		}
		
		// Find out which chains are now anchored and which still partial
		Set<AnchoredSubordinateStatementChain> anchoredChains = new LinkedHashSet<>();
		Set<List<SubordinateStatement>> remainingPartialChains = new LinkedHashSet<>();
		
		for (List<SubordinateStatement> chain: updatedChains) {
			SubordinateStatement last = chain.get(chain.size() - 1);
			EntityID lastIssuer = last.getClaimsSet().getIssuerEntityID();
			if (trustAnchors.contains(lastIssuer)) {
				// Reached statement from trust anchor about leaf or intermediate
				anchoredChains.add(new AnchoredSubordinateStatementChain(chain, trustAnchorECs.get(lastIssuer)));
			} else {
				// Add to incomplete chains
				remainingPartialChains.add(chain);
			}
		}
		
		for (List<SubordinateStatement> chain: remainingPartialChains) {
			
			SubordinateStatement last = chain.get(chain.size() - 1);
			
			List<EntityID> nextAuthorities = authorityHintsOfSuperiors.get(last.getClaimsSet().getIssuerEntityID());
			if (CollectionUtils.isEmpty(nextAuthorities)) {
				// Dead end
				continue;
			}
			
			// Extend the path with the next subject (the just appended
			// intermediate) so loops are detected one level up
			Set<EntityID> nextPathEntities = new HashSet<>(pathEntities);
			nextPathEntities.add(last.getClaimsSet().getIssuerEntityID());

			// Recursion
			anchoredChains.addAll(fetchStatementsFromAuthorities(
				last.getClaimsSet().getIssuerEntityID(),
				nextAuthorities,
				trustAnchors,
				nextPathEntities,
				chain));
		}
		
		return anchoredChains;
	}
	
	
	@Override
	public List<Throwable> getCollectedExceptions() {
		return collectedExceptions;
	}
}
