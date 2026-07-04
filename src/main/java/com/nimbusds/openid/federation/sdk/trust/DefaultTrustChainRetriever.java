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
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.oauth2.sdk.util.cache.Cache;
import com.nimbusds.oauth2.sdk.util.store.Store;
import com.nimbusds.openid.federation.sdk.entities.*;
import net.jcip.annotations.ThreadSafe;
import net.minidev.json.JSONObject;

import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;


/**
 * The default trust chain retriever.
 *
 * <p>Thread-safe, provided that the configured {@link EntityStatementRetriever},
 * {@link Cache} and {@link Store} implementations are thread-safe.
 */
@ThreadSafe
public class DefaultTrustChainRetriever implements TrustChainRetriever {

	/**
	 * The entity statement retriever.
	 */
	private final EntityStatementRetriever retriever;

	/**
	 * Optional cache for entity configurations, {@code null} if caching is
	 * disabled.
	 */
	private final Cache<EntityID, EntityConfiguration> entityConfigurationCache;

	/**
	 * Optional cache for subordinate statements, {@code null} if caching is
	 * disabled.
	 */
	private final Cache<Pair<Issuer, Subject>, SubordinateStatement> subordinateStatementCache;

	/**
	 * Optional store of federation fetch endpoint URIs, keyed by issuing
	 * authority entity ID. {@code null} if storing is disabled.
	 */
	private final Store<EntityID, URI> fetchEndpointStore;

	/**
	 * Encapsulates the initialised configuration.
	 */
	private static final class Config {

		/**
		 * The configured trust anchors.
		 */
		final Set<EntityID> trustAnchorIDs;

		/**
		 * The configured trust anchor entity configurations, keyed by
		 * trust anchor entity ID. Empty if none are configured.
		 */
		final Map<EntityID, EntityConfiguration> trustAnchorECs;

		/**
		 * The trust chain resolve settings.
		 */
		final TrustChainResolveSettings settings;

		Config(final Set<EntityID> trustAnchorIDs,
		       final Map<EntityID, EntityConfiguration> trustAnchorECs,
		       final TrustChainResolveSettings settings) {

			// Defensive copy, immutable
			this.trustAnchorIDs = Collections.unmodifiableSet(new HashSet<>(trustAnchorIDs));
			this.trustAnchorECs = Collections.unmodifiableMap(new HashMap<>(trustAnchorECs));
			this.settings = Objects.requireNonNull(settings);
		}
	}

	/**
	 * Atomic reference to the configuration.
	 */
	private final AtomicReference<Config> configRef = new AtomicReference<>();

	/**
	 * Creates a new trust chain retriever without caching.
	 *
	 * @param retriever The entity statement retriever. Must not be {@code null}.
	 */
	public DefaultTrustChainRetriever(final EntityStatementRetriever retriever) {
		this(retriever, null, null, null);
	}

	/**
	 * Creates a new trust chain retriever.
	 *
	 * @param retriever                 The entity statement retriever. Must not be
	 *                                  {@code null}.
	 * @param entityConfigurationCache  Optional cache for entity configurations,
	 *                                  {@code null} to disable caching.
	 * @param subordinateStatementCache Optional cache for subordinate statements,
	 *                                  {@code null} to disable caching.
	 */
	public DefaultTrustChainRetriever(final EntityStatementRetriever retriever,
			final Cache<EntityID, EntityConfiguration> entityConfigurationCache,
			final Cache<Pair<Issuer, Subject>, SubordinateStatement> subordinateStatementCache) {
		this(retriever, entityConfigurationCache, subordinateStatementCache, null);
	}

	/**
	 * Creates a new trust chain retriever.
	 *
	 * @param retriever                 The entity statement retriever. Must not be
	 *                                  {@code null}.
	 * @param entityConfigurationCache  Optional cache for entity configurations,
	 *                                  {@code null} to disable caching.
	 * @param subordinateStatementCache Optional cache for subordinate statements,
	 *                                  {@code null} to disable caching.
	 * @param fetchEndpointStore        Optional store of federation fetch endpoint
	 *                                  URIs keyed by issuing authority entity ID,
	 *                                  {@code null} to disable storing.
	 */
	public DefaultTrustChainRetriever(final EntityStatementRetriever retriever,
			final Cache<EntityID, EntityConfiguration> entityConfigurationCache,
			final Cache<Pair<Issuer, Subject>, SubordinateStatement> subordinateStatementCache,
			final Store<EntityID, URI> fetchEndpointStore) {
		this.retriever = Objects.requireNonNull(retriever);
		this.entityConfigurationCache = entityConfigurationCache;
		this.subordinateStatementCache = subordinateStatementCache;
		this.fetchEndpointStore = fetchEndpointStore;
	}

	@Override
	public void initWithTrustAnchorEntityIDs(final Set<EntityID> trustAnchors,
			final TrustChainResolveSettings settings) {

		if (CollectionUtils.isEmpty(trustAnchors)) {
			throw new IllegalArgumentException("The trust anchors must not be empty");
		}

		init(new Config(trustAnchors, Collections.emptyMap(), settings));
	}

	@Override
	public void initWithTrustAnchorEntityConfigurations(final Set<EntityConfiguration> trustAnchorECs,
			final TrustChainResolveSettings settings) {

		if (CollectionUtils.isEmpty(trustAnchorECs)) {
			throw new IllegalArgumentException("The trust anchor entity configurations must not be empty");
		}

		Map<EntityID, EntityConfiguration> taMap = new HashMap<>();
		for (EntityConfiguration ec : trustAnchorECs) {
			taMap.put(ec.getClaimsSet().getSubjectEntityID(), ec);
		}

		init(new Config(taMap.keySet(), taMap, settings));
	}

	private void init(final Config config) {

		if (!configRef.compareAndSet(null, config)) {
			throw new IllegalStateException("The trust chain retriever is already initialized");
		}
	}

	private Config getConfig() {

		Config config = configRef.get();
		if (config == null) {
			throw new IllegalStateException("The trust chain retriever is not initialized");
		}
		return config;
	}

	@Override
	public TrustChainSet retrieve(final EntityID target,
	                              final EntityType targetEntityType,
				      final Consumer<Throwable> exceptionAccumulator)
			throws UnsupportedEntityTypeException {

		getConfig(); // Make sure the retriever is initialised

		EntityConfiguration targetEC;
		try {
			targetEC = fetchEntityConfiguration(target);
		} catch (ResolveException e) {
			if (exceptionAccumulator != null) {
				exceptionAccumulator.accept(e);
			}
			return new TrustChainSet();
		}

		if (targetEntityType != null) {
			// Target entity must support the specified entity type
			if (targetEC.getClaimsSet().getMetadata(targetEntityType) == null) {
				throw new UnsupportedEntityTypeException(
						"Entity " + target + " is not " + targetEntityType.getValue());
			}
		}

		return retrieve(targetEC, exceptionAccumulator);
	}

	@Override
	public TrustChainSet retrieve(final EntityConfiguration entityConfiguration,
				      final Consumer<Throwable> exceptionAccumulator) {

		Config config = getConfig();

		final Date now = new Date();
		EntityID subjectEntityID = entityConfiguration.getClaimsSet().getSubjectEntityID();
		if (!isWithinValidityWindow(entityConfiguration, now)) {
			if (exceptionAccumulator != null) {
				exceptionAccumulator.accept(ecNotWithinValidityWindowException(subjectEntityID));
			}
			return new TrustChainSet();
		}

		if (prunesByTrustAnchorHints(entityConfiguration)) {
			// Soft config: the target's trust_anchor_hints don't include any
			// configured trust anchor, so no chain to one can be built
			if (exceptionAccumulator != null) {
				exceptionAccumulator.accept(new ResolveException("Entity "
						+ entityConfiguration.getClaimsSet().getSubjectEntityID()
						+ " trust_anchor_hints don't include a configured trust anchor"));
			}
			return new TrustChainSet();
		}

		List<EntityID> authorityHints = entityConfiguration.getClaimsSet().getAuthorityHints();

		if (CollectionUtils.isEmpty(authorityHints)) {
			// Dead end
			if (exceptionAccumulator != null) {
				exceptionAccumulator.accept(new ResolveException(
					"Entity " + entityConfiguration.getClaimsSet().getSubjectEntityID()
					+ " has no authority_hints"));
			}
			return new TrustChainSet();
		} else if (authorityHints.size() > config.settings.getMaxAuthorityHints()) {
			// Too many URLs to follow in authority_hints
			if (exceptionAccumulator != null) {
				exceptionAccumulator.accept(new ResolveException("Too many authority_hints for "
					+ entityConfiguration.getClaimsSet().getSubjectEntityID() + ": "
					+ authorityHints.size()));
			}
			return new TrustChainSet();
		}

		EntityID subject;
		try {
			subject = EntityID.parse(entityConfiguration.getClaimsSet().getSubject());
		} catch (ParseException e) {
			if (exceptionAccumulator != null) {
				exceptionAccumulator.accept(new ResolveException(
					"Entity " + entityConfiguration.getClaimsSet().getSubjectEntityID()
					+ " subject is illegal: " + e.getMessage(),
					e));
			}
			return new TrustChainSet();
		}

		// Per-retrieval working state: copy the configured trust anchor entity
		// configurations so traversal can cache fetched trust anchor ECs without
		// mutating the immutable shared configuration.
		Map<EntityID, EntityConfiguration> trustAnchorECs = new HashMap<>(config.trustAnchorECs);

		// Track the entities already on the path (starting with the trust
		// chain subject) to detect and break authority_hints loops
		Set<EntityID> pathEntities = new HashSet<>();
		pathEntities.add(subject);

		Set<AnchoredSubordinateStatementChain> anchoredChains = fetchStatementsFromAuthorities(
			subject,
			authorityHints,
			pathEntities,
			Collections.emptyList(),
			trustAnchorECs,
			exceptionAccumulator);

		TrustChainSet trustChains = new TrustChainSet();
		for (AnchoredSubordinateStatementChain chain : anchoredChains) {
			TrustChain trustChain;
                        try {
                                trustChain = new TrustChain(
                                        entityConfiguration,
                                        chain.getSubordinateStatements(),
                                        chain.getTrustAnchorEntityConfiguration());
                        } catch (InvalidTrustChainException e) {
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(e);
				}
                                continue;
                        }
                        trustChains.add(trustChain);
		}

		return trustChains;
	}

	/**
	 * Returns {@code true} if early stopping on a {@code trust_anchor_hints}
	 * mismatch is enabled (see
	 * {@link TrustChainResolveSettings#isStopOnNoMatchingTrustAnchorHints}) and the
	 * given entity declares {@code trust_anchor_hints} (OpenID Federation 1.0,
	 * section 3.1.2) none of which is a configured trust anchor. In that case a
	 * trust chain continuing through the entity cannot reach a configured trust
	 * anchor and the branch may be pruned.
	 *
	 * <p>
	 * The {@code trust_anchor_hints} claim is optional; if it is absent no
	 * conclusion can be drawn and {@code false} is returned.
	 *
	 * @param ec The entity configuration to check. Must not be {@code null}.
	 *
	 * @return {@code true} to stop traversing the chain through the entity.
	 */
	private boolean prunesByTrustAnchorHints(final EntityConfiguration ec) {

		Config config = getConfig();

		if (! config.settings.isStopOnNoMatchingTrustAnchorHints()) {
			return false;
		}

		List<EntityID> trustAnchorHints = ec.getClaimsSet().getTrustAnchorHints();
		if (CollectionUtils.isEmpty(trustAnchorHints)) {
			// trust_anchor_hints is optional - absent means no conclusion
			return false;
		}

		// Prune only if none of the declared hints is a configured trust anchor
		return Collections.disjoint(trustAnchorHints, config.trustAnchorIDs);
	}

	/**
	 * Fetches the subordinate statement(s) about the given subject from
	 * its authorities.
	 *
	 * @param subject              The subject entity. Must not be
	 *                             {@code null}.
	 * @param authorities          The authorities from which to fetch
	 *                             subordinate statements about the
	 *                             subject. Must contain at least one.
	 * @param pathEntities         The entity IDs already on the current
	 *                             path, from the trust chain subject up to
	 *                             (and including) the subject of this
	 *                             call. Used to detect and break
	 *                             {@code authority_hints} loops. Must not
	 *                             be {@code null}.
	 * @param partialChain         The current partial (non-anchored)
	 *                             subordinate statement chains where newly
	 *                             fetched matching subordinate statements
	 *                             can be appended. Empty on the first
	 *                             iteration. Must not be {@code null}.
	 * @param trustAnchorECs       Working copy of the trust anchor ECs.
	 *                             Must not be {@code null}.
	 * @param exceptionAccumulator Accumulates exceptions encountered
	 *                             during trust chain retrieval. May be
	 *                             {@code null}.
	 *
	 * @return The anchored subordinate statement chains.
	 */
	private Set<AnchoredSubordinateStatementChain> fetchStatementsFromAuthorities(
			final EntityID subject,
			final List<EntityID> authorities,
			final Set<EntityID> pathEntities,
			final List<SubordinateStatement> partialChain,
			final Map<EntityID, EntityConfiguration> trustAnchorECs,
			final Consumer<Throwable> exceptionAccumulator) {

		Config config = getConfig();

		// Number of updated chains equals number of authority_hints
		Set<List<SubordinateStatement>> updatedChains = new HashSet<>();

		// The authority hints of the superior(s), keyed by superior entity ID
		Map<EntityID, List<EntityID>> authorityHintsOfSuperiors = new HashMap<>();

		final Date now = new Date();

		for (EntityID authority : authorities) {

			// For each authority hint:

			if (authority == null) {
				continue; // skip
			}

			if (pathEntities.contains(authority)) {
				// OpenID Federation 1.0, section 10.1: if a loop is detected, the
				// authority hint that led to it must not be used
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(new ResolveException(
						"Loop detected in authority_hints at " + authority));
				}
				continue;
			}

			if (partialChain.size() >= config.settings.getMaxPathLength()) {
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(new ResolveException(
						"Reached max number of intermediates in chain at " + subject));
				}
				continue;
			}

			EntityConfiguration superiorEC = resolveKnownSuperiorEntityConfiguration(authority, trustAnchorECs);

			try {
				superiorEC = ensureSuperiorEntityConfiguration(authority, superiorEC);
			} catch (ResolveException e) {
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(new ResolveException(
						"Couldn't fetch entity configuration from "
						+ authority + ": " + e.getMessage(), e));
				}
				continue;
			}

			if (!isWithinValidityWindow(superiorEC, now)) {
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(ecNotWithinValidityWindowException(authority));
				}
				continue;
			}

			List<EntityID> authorityHints = superiorEC.getClaimsSet().getAuthorityHints();
			if (CollectionUtils.isNotEmpty(authorityHints) && authorityHints.size() > config.settings.getMaxAuthorityHints()) {
				// Too many URLs to follow in authority_hints
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(new ResolveException("Too many authority_hints for " + authority
						+ ": " + authorityHints.size()));
				}
				continue;
			}
			authorityHintsOfSuperiors.put(authority, authorityHints);

			if (config.trustAnchorIDs.contains(superiorEC.getClaimsSet().getSubjectEntityID())) {
				// Reached superior that is a trust anchor, store its EC and JWK set
				trustAnchorECs.put(superiorEC.getClaimsSet().getSubjectEntityID(), superiorEC);
			} else if (prunesByTrustAnchorHints(superiorEC)) {
				// Soft config: the superior (an intermediate) declares
				// trust_anchor_hints none of which is a configured trust
				// anchor, so a chain continuing up through it cannot reach one -
				// prune this branch before fetching its subordinate statement
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(new ResolveException("Aborting chain at " + authority
						+ ": its trust_anchor_hints don't include a configured trust anchor"));
				}
				continue;
			}

			SubordinateStatement subordinateStatement = fetchSubordinateStatementFromStore(authority, subject);

			if (subordinateStatement == null) {

				URI fetchEndpointURI;
				try {
					fetchEndpointURI = resolveFetchEndpointURI(authority, superiorEC);
				} catch (ResolveException e) {
					if (exceptionAccumulator != null) {
						exceptionAccumulator.accept(e);
					}
					continue;
				}

				try {
					subordinateStatement = fetchSubordinateStatementAtEndpoint(authority, subject,
							fetchEndpointURI);
				} catch (ResolveException e) {
					if (exceptionAccumulator != null) {
						exceptionAccumulator.accept(new ResolveException("Couldn't fetch subordinate statement from "
						+ fetchEndpointURI + ": " + e.getMessage(), e));
					}
					continue;
				}
			}

			if (!subordinateStatement.getClaimsSet().isWithinValidityWindow(now)) {
				if (exceptionAccumulator != null) {
					exceptionAccumulator.accept(new ResolveException(
						"Subordinate statement is not within its validity window: "
						+ authority));
				}
				continue;
			}

			List<SubordinateStatement> updatedChain = new LinkedList<>(partialChain);
			updatedChain.add(subordinateStatement);
			updatedChains.add(Collections.unmodifiableList(updatedChain));
		}

		// Find out which chains are now anchored and which still partial
		Set<AnchoredSubordinateStatementChain> anchoredChains = new LinkedHashSet<>();
		Set<List<SubordinateStatement>> remainingPartialChains = new LinkedHashSet<>();

		for (List<SubordinateStatement> chain : updatedChains) {
			SubordinateStatement last = chain.get(chain.size() - 1);
			EntityID lastIssuer = last.getClaimsSet().getIssuerEntityID();
			if (config.trustAnchorIDs.contains(lastIssuer)) {
				// Reached statement from trust anchor about leaf or intermediate
				anchoredChains.add(new AnchoredSubordinateStatementChain(chain, trustAnchorECs.get(lastIssuer)));
			} else {
				// Add to incomplete chains
				remainingPartialChains.add(chain);
			}
		}

		for (List<SubordinateStatement> chain : remainingPartialChains) {

			SubordinateStatement last = chain.get(chain.size() - 1);

			List<EntityID> nextAuthorities = authorityHintsOfSuperiors
					.get(last.getClaimsSet().getIssuerEntityID());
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
					nextPathEntities,
					chain,
					trustAnchorECs,
					exceptionAccumulator));
		}

		return anchoredChains;
	}

	/**
	 * Fetches an entity configuration, using the optional cache if configured.
	 *
	 * @param target The entity ID. Must not be {@code null}.
	 *
	 * @return The entity configuration.
	 *
	 * @throws ResolveException If fetching failed.
	 */
	private EntityConfiguration fetchEntityConfiguration(final EntityID target)
			throws ResolveException {

		if (entityConfigurationCache != null) {
			EntityConfiguration cached = entityConfigurationCache.get(target);
			if (cached != null) {
				return cached;
			}
		}

                EntityConfiguration entityConfiguration;
                try {
                        entityConfiguration = retriever.fetchEntityConfiguration(target);
                } catch (IOException e) {
                        throw new ResolveException(e.getMessage(), e);
                }

                if (entityConfigurationCache != null) {
			entityConfigurationCache.put(
					target,
					entityConfiguration,
					entityConfiguration.getClaimsSet().getExpirationTime());
		}

		return entityConfiguration;
	}

	private EntityConfiguration getCachedEntityConfiguration(final EntityID target) {

		if (entityConfigurationCache == null) {
			return null;
		}
		return entityConfigurationCache.get(target);
	}

	/**
	 * Returns a provided or cached superior entity configuration without
	 * fetching.
	 */
	private EntityConfiguration resolveKnownSuperiorEntityConfiguration(
			final EntityID authority,
			final Map<EntityID, EntityConfiguration> trustAnchorECs) {

		EntityConfiguration superiorEC = trustAnchorECs.get(authority);
		if (superiorEC == null) {
			superiorEC = getCachedEntityConfiguration(authority);
		}
		return superiorEC;
	}

	/**
	 * Returns the superior entity configuration, fetching it if not already
	 * known.
	 */
	private EntityConfiguration ensureSuperiorEntityConfiguration(final EntityID authority,
			final EntityConfiguration knownSuperiorEC)
			throws ResolveException {

		if (knownSuperiorEC != null) {
			return knownSuperiorEC;
		}
		return fetchEntityConfiguration(authority);
	}

	private static boolean isWithinValidityWindow(final EntityConfiguration entityConfiguration,
			final Date now) {

		return entityConfiguration.getClaimsSet().isWithinValidityWindow(now);
	}

	private static ResolveException ecNotWithinValidityWindowException(final EntityID entityID) {

		return new ResolveException("Entity configuration is not within its validity window: " + entityID);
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

	/**
	 * Resolves the federation fetch endpoint URI from the superior entity
	 * configuration metadata.
	 *
	 * @throws ResolveException If the fetch endpoint could not be resolved.
	 */
	private URI resolveFetchEndpointURI(final EntityID authority, final EntityConfiguration superiorEC)
			throws ResolveException {

		JSONObject metadataJSONObject = superiorEC.getClaimsSet()
				.getMetadata(EntityType.FEDERATION_ENTITY);
		if (metadataJSONObject == null) {
			throw new ResolveException("No federation entity metadata for " + authority);
		}

		ReadOnlyFederationEntityMetadata authorityMetadata;
		try {
			authorityMetadata = FederationEntityMetadata.parse(metadataJSONObject);
		} catch (ParseException e) {
			throw new ResolveException("Invalid federation entity metadata for "
					+ authority + ": " + e.getMessage(), e);
		}

		URI fetchEndpointURI = authorityMetadata.getFetchEndpointURI();
		if (fetchEndpointURI == null) {
			throw new ResolveException("No federation_fetch_endpoint in metadata for " + authority);
		}

		return fetchEndpointURI;
	}

	/**
	 * Returns a cached subordinate statement or fetches one using a stored fetch
	 * endpoint. Returns {@code null} if the subordinate statement cache missed and
	 * no stored endpoint is available or the fetch from it failed.
	 */
	private SubordinateStatement fetchSubordinateStatementFromStore(final EntityID issuer,
			final EntityID subject) {

		Pair<Issuer, Subject> cacheKey = subordinateStatementCacheKey(issuer, subject);

		if (subordinateStatementCache != null) {
			SubordinateStatement cached = subordinateStatementCache.get(cacheKey);
			if (cached != null) {
				return cached;
			}
		}

		URI storedFetchEndpoint = getStoredFetchEndpoint(issuer);
		if (storedFetchEndpoint == null) {
			return null;
		}

		try {
			return fetchSubordinateStatementAtEndpoint(issuer, subject, storedFetchEndpoint);
		} catch (ResolveException e) {
			return null;
		}
	}

	/**
	 * Fetches a subordinate statement from the specified federation fetch
	 * endpoint and updates the optional fetch endpoint store and subordinate
	 * statement cache.
	 *
	 * @param issuer        The issuing entity ID. Must not be {@code null}.
	 * @param subject       The statement subject. Must not be {@code null}.
	 * @param fetchEndpoint The federation fetch endpoint. Must not be {@code null}.
	 *
	 * @return The subordinate statement.
	 *
	 * @throws ResolveException If fetching failed.
	 */
	private SubordinateStatement fetchSubordinateStatementAtEndpoint(final EntityID issuer,
			final EntityID subject,
			final URI fetchEndpoint)
			throws ResolveException {

		Pair<Issuer, Subject> cacheKey = subordinateStatementCacheKey(issuer, subject);

                SubordinateStatement subordinateStatement;
                try {
                        subordinateStatement = retriever.fetchSubordinateStatement(issuer, fetchEndpoint, subject);
                } catch (IOException e) {
                        throw new ResolveException(e.getMessage(), e);
                }

                storeFetchEndpoint(issuer, fetchEndpoint);

		if (subordinateStatementCache != null) {
			subordinateStatementCache.put(
					cacheKey,
					subordinateStatement,
					subordinateStatement.getClaimsSet().getExpirationTime());
		}

		return subordinateStatement;
	}

	private static Pair<Issuer, Subject> subordinateStatementCacheKey(final EntityID issuer,
			final EntityID subject) {

		return new Pair<>(new Issuer(issuer.getValue()), new Subject(subject.getValue()));
	}
}
