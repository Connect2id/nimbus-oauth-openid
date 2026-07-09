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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.MapUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.UnsupportedEntityTypeException;
import net.jcip.annotations.NotThreadSafe;

import java.util.*;

/**
 * Trust chain resolver.
 *
 * <p>
 * Retrieves and verifies the trust chains for a federation entity.
 *
 * <p>
 * Related specifications:
 *
 * <ul>
 * <li>OpenID Federation 1.0, section 4.
 * </ul>
 *
 * <p>
 * Provide either a map of trust anchor JWK sets or a set of trust anchor entity
 * configurations.
 *
 * <p>
 * This class is not considered thread-safe.
 */
@NotThreadSafe
public class TrustChainResolver {

	/**
	 * The configured trust anchors with their public JWK sets.
	 */
	private final Map<EntityID, JWKSet> trustAnchors;

	/**
	 * The configured trust anchors with their entity configurations.
	 */
	private final Map<EntityID, EntityConfiguration> trustAnchorEntityConfigurations;

	/**
	 * The trust chain retriever.
	 */
	private final TrustChainRetriever trustChainRetriever;

	/**
	 * The trust chain resolver settings.
	 */
	private final TrustChainResolverSettings settings;

	/**
	 * Creates a resolver with the specified trust anchors and a default retriever.
	 *
	 * @param trustAnchors The trust anchors with their public JWK sets. Must not be
	 *                     empty. Values must not be {@code null}.
	 */
	public TrustChainResolver(final Map<EntityID, JWKSet> trustAnchors) {
		this(
				trustAnchors,
				null,
				new DefaultTrustChainRetriever(),
				TrustChainResolverSettings.DEFAULT);
	}

	/**
	 * Creates a resolver with the specified trust anchor entity configurations and
	 * a default retriever.
	 *
	 * @param trustAnchorEntityConfigurations The trust anchor entity
	 *                                        configurations. Must not be empty.
	 */
	public TrustChainResolver(final Set<EntityConfiguration> trustAnchorEntityConfigurations) {
		this(
				null,
				toTrustAnchorECMap(trustAnchorEntityConfigurations),
				new DefaultTrustChainRetriever(),
				TrustChainResolverSettings.DEFAULT);
	}

	/**
	 * Creates a resolver with the specified trust anchors, settings, and
	 * retriever.
	 *
	 * @param trustAnchors The trust anchors with their public JWK sets. Must not
	 *                     be empty. Values must not be {@code null}.
	 * @param settings     The trust chain resolver settings. Must not be
	 *                     {@code null}.
	 * @param retriever    The trust chain retriever. Must not be {@code null}.
	 */
	public TrustChainResolver(final Map<EntityID, JWKSet> trustAnchors,
			final TrustChainResolverSettings settings,
			final TrustChainRetriever retriever) {
		this(trustAnchors, null, retriever, settings);
	}

	/**
	 * Creates a resolver with the specified trust anchor entity configurations,
	 * settings, and retriever.
	 *
	 * @param trustAnchorEntityConfigurations The trust anchor entity
	 *                                        configurations. Must not be empty.
	 * @param settings                        The trust chain resolver settings.
	 *                                        Must not be {@code null}.
	 * @param retriever                       The trust chain retriever. Must not be
	 *                                        {@code null}.
	 */
	public TrustChainResolver(final Set<EntityConfiguration> trustAnchorEntityConfigurations,
			final TrustChainResolverSettings settings,
			final TrustChainRetriever retriever) {
		this(null, toTrustAnchorECMap(trustAnchorEntityConfigurations), retriever, settings);
	}

	private TrustChainResolver(final Map<EntityID, JWKSet> trustAnchors,
			final Map<EntityID, EntityConfiguration> trustAnchorEntityConfigurations,
			final TrustChainRetriever trustChainRetriever,
			final TrustChainResolverSettings settings) {

		if (MapUtils.isEmpty(trustAnchors) && MapUtils.isEmpty(trustAnchorEntityConfigurations)) {
			throw new IllegalArgumentException(
					"Either trust anchors or trust anchor entity configurations must be provided");
		}

		if (!MapUtils.isEmpty(trustAnchors) && !MapUtils.isEmpty(trustAnchorEntityConfigurations)) {
			throw new IllegalArgumentException(
					"Trust anchors and trust anchor entity configurations are mutually exclusive");
		}

		if (MapUtils.isNotEmpty(trustAnchors)) {
			ensureNonNullTrustAnchorJWKSets(trustAnchors);
		}

		this.trustAnchors = trustAnchors;
		this.trustAnchorEntityConfigurations = trustAnchorEntityConfigurations;
		this.trustChainRetriever = Objects.requireNonNull(trustChainRetriever);
		this.settings = Objects.requireNonNull(settings);
		initRetriever();
	}

	private static Map<EntityID, EntityConfiguration> toTrustAnchorECMap(
			final Set<EntityConfiguration> trustAnchorEntityConfigurations) {

		if (CollectionUtils.isEmpty(trustAnchorEntityConfigurations)) {
			throw new IllegalArgumentException("The trust anchor entity configurations must not be empty");
		}

		Map<EntityID, EntityConfiguration> map = new HashMap<>();

		for (EntityConfiguration ec : trustAnchorEntityConfigurations) {
			EntityID anchorID = ec.getClaimsSet().getSubjectEntityID();
			if (map.put(anchorID, ec) != null) {
				throw new IllegalArgumentException("Duplicate trust anchor entity ID: " + anchorID);
			}
		}

		return map;
	}

	private static void ensureNonNullTrustAnchorJWKSets(final Map<EntityID, JWKSet> trustAnchors) {

		for (Map.Entry<EntityID, JWKSet> en : trustAnchors.entrySet()) {
			if (en.getValue() == null) {
				throw new IllegalArgumentException(
						"The trust anchors map must not contain null JWK sets");
			}
		}
	}

	/**
	 * Resolves the trust chains for the specified target entity ID.
	 *
	 * @param target           The target entity ID. Must not be {@code null}.
	 * @param targetEntityType The expected entity type of the target, {@code null}
	 *                         if not specified.
	 *
	 * @return The resolved trust chains.
	 *
	 * @throws ResolveException               If no trust chain could be resolved.
	 * @throws UnsupportedEntityTypeException If the target entity configuration
	 *                                        does not support the specified entity
	 *                                        type.
	 * @throws JOSEException                  On an internal JOSE exception.
	 */
	public TrustChainSet resolveTrustChains(final EntityID target,
			final EntityType targetEntityType)
			throws ResolveException, UnsupportedEntityTypeException, JOSEException {

		Objects.requireNonNull(target);
		ensureTargetIsNotTrustAnchor(target);
		List<Throwable> accumulatedExceptions = new LinkedList<>();
		Set<TrustChain> fetchedTrustChains = trustChainRetriever.retrieve(target, targetEntityType,
				accumulatedExceptions::add);
		return verifyTrustChains(fetchedTrustChains, accumulatedExceptions);
	}

	/**
	 * Resolves the trust chains for the specified target entity configuration.
	 *
	 * @param targetEntityConfiguration The target entity configuration. Must not be
	 *                                  {@code null}.
	 *
	 * @return The resolved trust chains.
	 *
	 * @throws ResolveException If no trust chain could be resolved.
	 * @throws JOSEException    On an internal JOSE exception.
	 */
	public TrustChainSet resolveTrustChains(final EntityConfiguration targetEntityConfiguration)
			throws ResolveException, JOSEException {

		Objects.requireNonNull(targetEntityConfiguration);
		EntityID target = targetEntityConfiguration.getClaimsSet().getSubjectEntityID();
		ensureTargetIsNotTrustAnchor(target);
		List<Throwable> accumulatedExceptions = new LinkedList<>();
		Set<TrustChain> fetchedTrustChains = trustChainRetriever.retrieve(targetEntityConfiguration,
				accumulatedExceptions::add);
		return verifyTrustChains(fetchedTrustChains, accumulatedExceptions);
	}

	private void initRetriever() {

		TrustChainRetrieverSettings retrieverSettings = settings.getRetrieverSettings();

		if (trustAnchors != null) {
			trustChainRetriever.initWithTrustAnchorEntityIDs(trustAnchors.keySet(), retrieverSettings);
		} else {
			trustChainRetriever.initWithTrustAnchorEntityConfigurations(
					new HashSet<>(trustAnchorEntityConfigurations.values()),
					retrieverSettings);
		}
	}

	private void ensureTargetIsNotTrustAnchor(final EntityID target) throws ResolveException {

		if ((trustAnchors != null && trustAnchors.containsKey(target))
				|| (trustAnchors == null && trustAnchorEntityConfigurations.containsKey(target))) {
			throw new ResolveException("Target is trust anchor");
		}
	}

	private JWKSet getTrustAnchorJWKSet(final EntityID anchor) {

		JWKSet anchorJWKSet = null;

		if (trustAnchors != null) {
			anchorJWKSet = trustAnchors.get(anchor);
		}

		if (anchorJWKSet == null && trustAnchorEntityConfigurations != null) {
			EntityConfiguration configuredAnchorEC = trustAnchorEntityConfigurations.get(anchor);
			if (configuredAnchorEC != null) {
				anchorJWKSet = configuredAnchorEC.getClaimsSet().getJWKSet();
			}
		}

		return anchorJWKSet;
	}

	private TrustChainSet verifyTrustChains(final Set<TrustChain> fetchedTrustChains,
						final List<Throwable> accumulatedExceptions)
                throws ResolveException, JOSEException {

		if (fetchedTrustChains.isEmpty()) {
			if (accumulatedExceptions.isEmpty()) {
				throw new ResolveException("No trust chain leading up to a trust anchor");
			} else if (accumulatedExceptions.size() == 1) {
				Throwable cause = accumulatedExceptions.get(0);
				throw new ResolveException("Couldn't resolve trust chain: " + cause.getMessage(),
						cause);
			} else {
				throw new ResolveException("Couldn't resolve trust chain due to multiple causes",
						accumulatedExceptions);
			}
		}

		List<Throwable> verificationExceptions = new LinkedList<>();
		TrustChainSet verifiedTrustChains = new TrustChainSet();
		Date now = new Date();

		for (TrustChain chain : fetchedTrustChains) {
			if (!chain.isWithinValidityWindow(now)) {
				verificationExceptions.add(
						new ResolveException("Trust chain is not within its validity window"));
				continue;
			}

			EntityID anchor = chain.getTrustAnchorEntityID();
			JWKSet anchorJWKSet = getTrustAnchorJWKSet(anchor);

			if (anchorJWKSet == null) {
				verificationExceptions.add(new ResolveException(
						"No trust anchor JWK set available for " + anchor));
				continue;
			}

			try {
				chain.verifySignatures(anchorJWKSet, settings.getVerifySettings());
			} catch (InvalidTrustChainException e) {
				verificationExceptions.add(e);
				continue;
			}

			verifiedTrustChains.add(chain);
		}

		if (verifiedTrustChains.isEmpty()) {

			List<Throwable> moreAccumulatedExceptions = new LinkedList<>(accumulatedExceptions);
			moreAccumulatedExceptions.addAll(verificationExceptions);

			if (verificationExceptions.size() == 1) {
				Throwable cause = verificationExceptions.get(0);
				throw new ResolveException("Couldn't resolve trust chain: " + cause.getMessage(),
						moreAccumulatedExceptions);
			} else {
				throw new ResolveException("Couldn't resolve a trust chain due to multiple causes",
						moreAccumulatedExceptions);
			}
		}

		return verifiedTrustChains;
	}
}
