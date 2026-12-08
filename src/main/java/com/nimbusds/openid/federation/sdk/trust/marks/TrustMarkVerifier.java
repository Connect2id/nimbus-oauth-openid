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
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.MapUtils;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationJWT;
import com.nimbusds.openid.federation.sdk.entities.DefaultEntityStatementRetriever;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityStatementRetriever;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.UnsupportedEntityTypeException;
import com.nimbusds.openid.federation.sdk.trust.DefaultTrustChainRetriever;
import com.nimbusds.openid.federation.sdk.trust.ResolveException;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import com.nimbusds.openid.federation.sdk.trust.TrustChainResolver;
import com.nimbusds.openid.federation.sdk.trust.TrustChainSet;
import net.jcip.annotations.ThreadSafe;

import java.util.*;


/**
 * Trust mark verifier.
 * <p>
 * Verifies trust mark instances, including optional trust mark delegation.
 * <p>
 * The caller supplies a verified subject {@link TrustChain} that includes the
 * Trust Anchor entity configuration. Before validating a trust mark, this
 * verifier establishes trust in the Trust Mark Issuer by resolving a trust
 * chain from the issuer to that Trust Anchor (OpenID Federation 1.0,
 * section 10), except when the issuer is the Trust Anchor itself.
 * <p>
 * Related specifications:
 * <ul>
 * <li>OpenID Federation 1.0, sections 7.2.2, 7.3, 10 and 17.5.
 * </ul>
 * <p>
 * Thread-safe, provided that the configured
 * {@link EntityStatementRetriever} implementation is thread-safe.
 */
@ThreadSafe
public class TrustMarkVerifier {


        /**
         * The entity statement retriever.
         */
        private final EntityStatementRetriever entityStatementRetriever;


        /**
         * The permitted JWS algorithms.
         */
        private final List<JWSAlgorithm> permittedJWSAlgs;


        /**
         * Creates a new trust mark verifier with a default entity statement retriever.
         */
        public TrustMarkVerifier() {
                this(new DefaultEntityStatementRetriever());
        }


        /**
         * Creates a new trust mark verifier.
         *
         * @param entityStatementRetriever The entity statement retriever. Must not be
         *                                 {@code null}.
         */
        public TrustMarkVerifier(final EntityStatementRetriever entityStatementRetriever) {

                this(entityStatementRetriever, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        /**
         * Creates a new trust mark verifier.
         *
         * @param entityStatementRetriever The entity statement retriever. Must not be
         *                                 {@code null}.
         * @param permittedJWSAlgs         The permitted JWS algorithms. Must not be
         *                                 {@code null}.
         */
        public TrustMarkVerifier(final EntityStatementRetriever entityStatementRetriever,
                                 final List<JWSAlgorithm> permittedJWSAlgs) {

                this.entityStatementRetriever = Objects.requireNonNull(entityStatementRetriever);
                this.permittedJWSAlgs = Objects.requireNonNull(permittedJWSAlgs);
        }


        /**
         * Verifies the trust marks of the specified type for the given trust chain.
         *
         * @param trustChain The trust chain, which must include the trust anchor entity
         *                   configuration. Must not be {@code null}.
         * @param type       The trust mark type. Must not be {@code null}.
         *
         * @return The verified trust marks, empty if no trust marks of the specified type are
         * found.
         *
         * @throws IllegalArgumentException If the trust chain does not include the trust anchor
         *                                  entity configuration.
         * @throws ResolveException         If one or more trust marks of the specified type were
         *                                  found, but failed to validate.
         * @throws JOSEException            On an internal JOSE exception.
         */
        public List<TrustMark> verify(final TrustChain trustChain, final TrustMarkType type)
                throws ResolveException, JOSEException {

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

                for (TrustMark trustMark: trustMarks) {
                        verifiedTrustMarks.add(verifyTrustMark(
                                trustMark,
                                leafSubjectID,
                                anchorEC,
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
                                          final EntityConfiguration anchorEC,
                                          final EntityID anchorID,
                                          final JWKSet anchorJWKSet,
                                          final TrustMarkOwner trustMarkOwner,
                                          final List<EntityID> trustedIssuers,
                                          final Date now,
                                          final Map<EntityID, JWKSet> issuerJWKSets)
                throws ResolveException, JOSEException {

                TrustMarkClaimsSet trustMarkClaims = trustMark.getClaimsSet();

                if (!leafSubjectID.equals(trustMarkClaims.getSubjectEntityID())) {
                        throw new ResolveException(
                                "Trust mark subject does not match entity configuration subject");
                }

                if (!trustMarkClaims.isWithinValidityWindow(now)) {
                        throw new ResolveException("Trust mark is not within its validity window");
                }
                EntityID issuerID = trustMarkClaims.getIssuerEntityID();

                if (CollectionUtils.isNotEmpty(trustedIssuers) && !trustedIssuers.contains(issuerID)) {
                        throw new ResolveException(
                                "Trust mark issuer " + issuerID + " is not trusted for type "
                                        + trustMarkClaims.getType());
                }

                JWKSet issuerJWKSet = resolveIssuerJWKSet(
                        issuerID,
                        anchorEC,
                        anchorID,
                        anchorJWKSet,
                        issuerJWKSets);
                verifySignature(trustMark, issuerJWKSet, permittedJWSAlgs, "Invalid trust mark");

                TrustMarkDelegation delegation = trustMarkClaims.getDelegation();

                if (trustMarkOwner != null) {
                        if (delegation == null) {
                                throw new ResolveException("Trust mark must contain a delegation claim");
                        }

                        verifyDelegation(delegation, trustMark, trustMarkOwner, now, permittedJWSAlgs);
                } else if (delegation != null) {
                        throw new ResolveException(
                                "Trust mark delegation is not configured in trust anchor trust_mark_owners");
                }

                return trustMark;
        }


        private JWKSet resolveIssuerJWKSet(final EntityID issuerID,
                                           final EntityConfiguration anchorEC,
                                           final EntityID anchorID,
                                           final JWKSet anchorJWKSet,
                                           final Map<EntityID, JWKSet> issuerJWKSets)
                throws ResolveException, JOSEException {

                JWKSet issuerJWKSet = issuerJWKSets.get(issuerID);

                if (issuerJWKSet != null) {
                        return issuerJWKSet;
                }

                if (issuerID.equals(anchorID)) {
                        issuerJWKSet = anchorJWKSet;
                } else {
                        issuerJWKSet = resolveIssuerJWKSetViaTrustChain(issuerID, anchorEC);
                }

                issuerJWKSets.put(issuerID, issuerJWKSet);
                return issuerJWKSet;
        }


        private JWKSet resolveIssuerJWKSetViaTrustChain(final EntityID issuerID,
                                                        final EntityConfiguration anchorEC)
                throws ResolveException, JOSEException {

                FederationSettings settings = new FederationSettings.Builder(
                        Collections.singleton(anchorEC))
                        .permittedJWSAlgs(permittedJWSAlgs)
                        .build();

                TrustChainResolver resolver = new TrustChainResolver(
                        settings,
                        new DefaultTrustChainRetriever(
                                entityStatementRetriever,
                                entityStatementRetriever));

                TrustChainSet chains;
                try {
                        chains = resolver.resolveTrustChains(issuerID, (EntityType) null);
                } catch (UnsupportedEntityTypeException e) {
                        throw new ResolveException(
                                "Couldn't establish trust in trust mark issuer " + issuerID
                                        + ": " + e.getMessage(),
                                e);
                }

                TrustChain issuerTrustChain = chains.getShortest();

                if (issuerTrustChain == null) {
                        throw new ResolveException(
                                "Couldn't establish trust in trust mark issuer " + issuerID);
                }

                return issuerTrustChain.getSubjectEntityConfiguration()
                        .getClaimsSet()
                        .getJWKSet();
        }


        private static void verifyDelegation(final TrustMarkDelegation delegation,
                                             final TrustMark trustMark,
                                             final TrustMarkOwner trustMarkOwner,
                                             final Date now,
                                             final List<JWSAlgorithm> permittedJWSAlgs)
                throws ResolveException, JOSEException {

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

                if (!delegationClaims.isWithinValidityWindow(now)) {
                        throw new ResolveException("Trust mark delegation is not within its validity window");
                }

                verifySignature(delegation, trustMarkOwner.getJWKSet(), permittedJWSAlgs,
                                "Invalid trust mark delegation");
        }


        private static void verifySignature(final OpenIDFederationJWT jwt,
                                            final JWKSet jwkSet,
                                            final List<JWSAlgorithm> permittedJWSAlgs,
                                            final String failureMessage)
                throws ResolveException, JOSEException {

                try {
                        jwt.verifySignature(jwkSet, permittedJWSAlgs);
                } catch (BadJOSEException e) {
                        throw new ResolveException(failureMessage + ": " + e.getMessage(), e);
                }
        }
}
