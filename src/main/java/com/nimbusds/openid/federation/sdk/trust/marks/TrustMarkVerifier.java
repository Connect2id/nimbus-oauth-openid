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

package com.nimbusds.openid.federation.sdk.trust.marks;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.MapUtils;
import com.nimbusds.oauth2.sdk.util.cache.Cache;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationJWT;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.DefaultEntityStatementRetriever;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationRetriever;
import com.nimbusds.openid.federation.sdk.trust.ResolveException;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import net.jcip.annotations.ThreadSafe;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Trust mark verifier.
 *
 * <p>
 * Verifies trust mark instances, including optional trust mark delegation.
 *
 * <p>
 * The caller is expected to have established a verified trust chain before
 * invoking this verifier.
 *
 * <p>
 * Related specifications:
 *
 * <ul>
 * <li>OpenID Federation 1.0, sections 7.2.2, 7.3 and 17.5.
 * </ul>
 *
 * <p>
 * Thread-safe, provided that the configured
 * {@link EntityConfigurationRetriever} and {@link Cache} implementations are
 * thread-safe.
 */
@ThreadSafe
public class TrustMarkVerifier {

	/**
	 * The entity configuration retriever.
	 */
	private final EntityConfigurationRetriever entityConfigurationRetriever;

	/**
	 * Optional cache for entity configurations, {@code null} if caching is
	 * disabled.
	 */
	private final Cache<EntityID, EntityConfiguration> entityConfigurationCache;

	/**
	 * Creates a new trust mark verifier with a default entity configuration
	 * retriever and no caching.
	 */
	public TrustMarkVerifier() {
		this(new DefaultEntityStatementRetriever(), null);
	}

	/**
	 * Creates a new trust mark verifier.
	 *
	 * @param entityConfigurationRetriever The entity configuration retriever. Must
	 *                                     not be {@code null}.
	 * @param entityConfigurationCache     Optional cache for entity configurations,
	 *                                     {@code null} to disable caching.
	 */
	public TrustMarkVerifier(final EntityConfigurationRetriever entityConfigurationRetriever,
			final Cache<EntityID, EntityConfiguration> entityConfigurationCache) {

		this.entityConfigurationRetriever = Objects.requireNonNull(entityConfigurationRetriever);
		this.entityConfigurationCache = entityConfigurationCache;
	}

	/**
	 * Verifies the trust marks of the specified type for the given trust chain.
	 *
	 * @param trustChain The trust chain, which must include the trust anchor entity
	 *                   configuration. Must not be {@code null}.
	 * @param type       The trust mark type. Must not be {@code null}.
	 *
	 * @return The verified trust marks, empty if no trust marks of the specified
	 *         type are found.
	 *
	 * @throws IllegalArgumentException If the trust chain does not include the
	 *                                  trust anchor entity configuration.
	 * @throws ResolveException         If verification failed.
	 */
	public List<TrustMark> verify(final TrustChain trustChain, final TrustMarkType type)
			throws ResolveException {

		Objects.requireNonNull(trustChain);
		Objects.requireNonNull(type);
		EntityConfiguration anchorEC = trustChain.getTrustAnchorConfiguration();

		if (anchorEC == null) {
			throw new IllegalArgumentException(
					"The trust chain must include the trust anchor entity configuration");
		}

		EntityConfiguration leafEC = trustChain.getSubjectEntityConfiguration();
		List<TrustMark> trustMarks = leafEC.getClaimsSet().getTrustMarksByType(type);

		if (CollectionUtils.isEmpty(trustMarks)) {
			return Collections.emptyList();
		}

		Map<TrustMarkType, List<EntityID>> trustMarkIssuers = anchorEC.getClaimsSet().getTrustMarkIssuers();

		if (MapUtils.isEmpty(trustMarkIssuers) || !trustMarkIssuers.containsKey(type)) {
			throw new ResolveException(
					"Trust mark type is not listed in trust anchor trust_mark_issuers");
		}

		Map<TrustMarkType, TrustMarkOwner> trustMarkOwners = anchorEC.getClaimsSet().getTrustMarkOwners();
		TrustMarkOwner trustMarkOwner = trustMarkOwners != null ? trustMarkOwners.get(type) : null;
		List<EntityID> trustedIssuers = trustMarkIssuers.get(type);
		EntityID leafSubjectID = leafEC.getClaimsSet().getSubjectEntityID();
		EntityID anchorID = anchorEC.getClaimsSet().getSubjectEntityID();
		JWKSet anchorJWKSet = anchorEC.getClaimsSet().getJWKSet();
		Date now = new Date();
		Map<EntityID, JWKSet> issuerJWKSets = new HashMap<>();
		List<TrustMark> verifiedTrustMarks = new ArrayList<>(trustMarks.size());

		for (TrustMark trustMark : trustMarks) {
			verifiedTrustMarks.add(verifyTrustMark(
					trustMark,
					leafSubjectID,
					anchorID,
					anchorJWKSet,
					trustMarkOwner,
					trustedIssuers,
					now,
					issuerJWKSets));
		}

		return verifiedTrustMarks;
	}

	private TrustMark verifyTrustMark(final TrustMark trustMark,
			final EntityID leafSubjectID,
			final EntityID anchorID,
			final JWKSet anchorJWKSet,
			final TrustMarkOwner trustMarkOwner,
			final List<EntityID> trustedIssuers,
			final Date now,
			final Map<EntityID, JWKSet> issuerJWKSets)
			throws ResolveException {

		TrustMarkClaimsSet trustMarkClaims = trustMark.getClaimsSet();

		if (!leafSubjectID.equals(trustMarkClaims.getSubjectEntityID())) {
			throw new ResolveException(
					"Trust mark subject does not match entity configuration subject");
		}

		ensureWithinValidityWindow(trustMarkClaims, now, "Trust mark");
		EntityID issuerID = trustMarkClaims.getIssuerEntityID();

		if (CollectionUtils.isNotEmpty(trustedIssuers) && !trustedIssuers.contains(issuerID)) {
			throw new ResolveException(
					"Trust mark issuer " + issuerID + " is not trusted for type "
							+ trustMarkClaims.getType());
		}

		JWKSet issuerJWKSet = resolveIssuerJWKSet(issuerID, anchorID, anchorJWKSet, now, issuerJWKSets);
		verifySignature(trustMark, issuerJWKSet, "Trust mark signature verification failed");

		TrustMarkDelegation delegation = trustMarkClaims.getDelegation();

		if (trustMarkOwner != null) {
			if (delegation == null) {
				throw new ResolveException("Trust mark must contain a delegation claim");
			}

			verifyDelegation(delegation, trustMark, trustMarkOwner, now);
		} else if (delegation != null) {
			throw new ResolveException(
					"Trust mark delegation is not configured in trust anchor trust_mark_owners");
		}

		return trustMark;
	}

	private JWKSet resolveIssuerJWKSet(final EntityID issuerID,
			final EntityID anchorID,
			final JWKSet anchorJWKSet,
			final Date now,
			final Map<EntityID, JWKSet> issuerJWKSets)
			throws ResolveException {

		JWKSet issuerJWKSet = issuerJWKSets.get(issuerID);

		if (issuerJWKSet != null) {
			return issuerJWKSet;
		}

		if (issuerID.equals(anchorID)) {
			issuerJWKSet = anchorJWKSet;
		} else {
			EntityConfiguration issuerEC = fetchEntityConfiguration(issuerID);
			if (!issuerEC.getClaimsSet().isWithinValidityWindow(now)) {
				throw new ResolveException(
						"Trust mark issuer entity configuration is not within its validity window");
			}
			verifySignature(issuerEC, issuerEC.getClaimsSet().getJWKSet(),
					"Trust mark issuer entity configuration signature verification failed");
			issuerJWKSet = issuerEC.getClaimsSet().getJWKSet();
		}

		issuerJWKSets.put(issuerID, issuerJWKSet);
		return issuerJWKSet;
	}

	private static void verifyDelegation(final TrustMarkDelegation delegation,
			final TrustMark trustMark,
			final TrustMarkOwner trustMarkOwner,
			final Date now)
			throws ResolveException {

		TrustMarkDelegationClaimsSet delegationClaims = delegation.getClaimsSet();
		TrustMarkClaimsSet trustMarkClaims = trustMark.getClaimsSet();

		if (!trustMarkClaims.getIssuerEntityID().equals(delegationClaims.getSubjectEntityID())) {
			throw new ResolveException(
					"Trust mark issuer does not match delegation subject");
		}

		if (!trustMarkOwner.getSubjectEntityID().equals(delegationClaims.getIssuerEntityID())) {
			throw new ResolveException(
					"Trust mark owner does not match delegation issuer");
		}

		if (!trustMarkClaims.getType().equals(delegationClaims.getType())) {
			throw new ResolveException(
					"Trust mark type does not match delegation trust_mark_type");
		}

		ensureWithinValidityWindow(delegationClaims, now, "Trust mark delegation");

		verifySignature(delegation, trustMarkOwner.getJWKSet(),
				"Trust mark delegation signature verification failed");
	}

	private static void verifySignature(final OpenIDFederationJWT jwt,
			final JWKSet jwkSet,
			final String failureMessage)
			throws ResolveException {

		try {
			jwt.verifySignature(jwkSet);
		} catch (BadJOSEException | JOSEException e) {
			throw new ResolveException(failureMessage + ": " + e.getMessage(), e);
		}
	}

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
			entityConfiguration = entityConfigurationRetriever.fetchEntityConfiguration(target);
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

	private static void ensureWithinValidityWindow(final CommonTrustMarkClaimsSet claims,
			final Date now,
			final String label)
			throws ResolveException {

		Date iat = claims.getIssueTime();
		Date exp = claims.getExpirationTime();

		if (iat == null || !now.after(iat) || (exp != null && !now.before(exp))) {
			throw new ResolveException(label + " is not within its validity window");
		}
	}
}
