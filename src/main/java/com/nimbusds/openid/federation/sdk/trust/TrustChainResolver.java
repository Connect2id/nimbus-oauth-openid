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
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.UnsupportedEntityTypeException;
import net.jcip.annotations.NotThreadSafe;

import java.util.*;


/**
 * Trust chain resolver.
 * <p>
 * Retrieves and verifies the trust chains for a federation entity.
 * <p>
 * Related specifications:
 * <ul>
 * <li>OpenID Federation 1.0, section 4.
 * </ul>
 * <p>
 * This class is not considered thread-safe.
 */
@NotThreadSafe
public class TrustChainResolver {


        /**
         * The federation settings.
         */
        private final FederationSettings settings;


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
         * Creates a resolver with the specified federation settings and a default retriever.
         *
         * @param settings The federation settings. Must not be {@code null}. Must configure either
         *                 trust anchors with JWK sets or trust anchor entity configurations.
         */
        public TrustChainResolver(final FederationSettings settings) {
                this(settings, new DefaultTrustChainRetriever());
        }


        /**
         * Creates a resolver with the specified federation settings and retriever.
         *
         * @param settings  The federation settings. Must not be {@code null}.
         * @param retriever The trust chain retriever. Must not be {@code null}.
         */
        public TrustChainResolver(final FederationSettings settings,
                                  final TrustChainRetriever retriever) {

                this.settings = Objects.requireNonNull(settings);
                this.trustAnchors = settings.getTrustAnchors();
                this.trustAnchorEntityConfigurations = settings.getTrustAnchorEntityConfigurations();
                this.trustChainRetriever = Objects.requireNonNull(retriever);
                initRetriever();
        }


        /**
         * Resolves the trust chains for the specified target entity ID.
         *
         * @param target            The target entity ID. Must not be {@code null}.
         * @param targetEntityTypes The expected entity types of the target. The entity types are
         *                          treated as alternatives: the target is only required to
         *                          support at least one of them. If {@code null} or empty, an
         *                          entity type is not specified.
         *
         * @return The resolved trust chains. Contains at least one trust chain.
         *
         * @throws ResolveException               If no trust chain could be resolved.
         * @throws UnsupportedEntityTypeException If the target entity configuration does not
         *                                        support any of the specified entity types.
         * @throws JOSEException                  On an internal JOSE exception.
         */
        public TrustChainSet resolveTrustChains(final EntityID target,
                                                final Set<EntityType> targetEntityTypes)
                throws ResolveException, UnsupportedEntityTypeException, JOSEException {

                Objects.requireNonNull(target);
                ensureTargetIsNotTrustAnchor(target);
                List<Throwable> accumulatedExceptions = new LinkedList<>();
                Set<TrustChain> fetchedTrustChains = trustChainRetriever.retrieve(target, targetEntityTypes,
                        accumulatedExceptions::add);

                return verifyTrustChains(fetchedTrustChains, accumulatedExceptions);
        }


        /**
         * Resolves the trust chains for the specified target entity ID.
         *
         * @param target           The target entity ID. Must not be {@code null}.
         * @param targetEntityType The expected entity type of the target, {@code null} if not
         *                         specified.
         *
         * @return The resolved trust chains. Contains at least one trust chain.
         *
         * @throws ResolveException               If no trust chain could be resolved.
         * @throws UnsupportedEntityTypeException If the target entity configuration does not
         *                                        support the specified entity type.
         * @throws JOSEException                  On an internal JOSE exception.
         */
        public TrustChainSet resolveTrustChains(final EntityID target,
                                                final EntityType targetEntityType)
                throws ResolveException, UnsupportedEntityTypeException, JOSEException {

                if (targetEntityType != null) {
                        return resolveTrustChains(target, Collections.singleton(targetEntityType));
                } else {
                        return resolveTrustChains(target, (Set<EntityType>) null);
                }
        }


        /**
         * Resolves the trust chains for the specified target entity configuration.
         *
         * @param targetEntityConfiguration The target entity configuration. Must not be
         *                                  {@code null}.
         *
         * @return The resolved trust chains. Contains at least one trust chain.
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

                TrustChainRetrieverSettings retrieverSettings = settings.getTrustChainRetrieverSettings();

                if (trustAnchors != null) {
                        trustChainRetriever.initWithTrustAnchorEntityIDs(trustAnchors.keySet(), retrieverSettings);
                } else {
                        trustChainRetriever.initWithTrustAnchorEntityConfigurations(
                                new HashSet<>(trustAnchorEntityConfigurations.values()),
                                retrieverSettings);
                }
        }


        private void ensureTargetIsNotTrustAnchor(final EntityID target)
                throws ResolveException {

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

                for (TrustChain chain: fetchedTrustChains) {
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
                                chain.verifySignatures(anchorJWKSet, settings.getPermittedJWSAlgs());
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
