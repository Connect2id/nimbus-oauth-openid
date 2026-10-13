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
import net.jcip.annotations.ThreadSafe;

import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;


/**
 * The default trust chain retriever.
 * <p>Thread-safe, provided that the configured {@link EntityConfigurationRetriever}
 * and {@link SubordinateStatementRetriever} implementations are thread-safe.
 */
@ThreadSafe
public class DefaultTrustChainRetriever implements TrustChainRetriever {


        /**
         * The entity configuration retriever.
         */
        private final EntityConfigurationRetriever ecRetriever;


        /**
         * The subordinate statement retriever.
         */
        private final SubordinateStatementRetriever ssRetriever;


        /**
         * Encapsulates the initialised configuration.
         */
        private static final class Config {


                /**
                 * The configured trust anchors.
                 */
                final Set<EntityID> trustAnchorIDs;


                /**
                 * The configured trust anchor entity configurations, keyed by trust anchor entity
                 * ID. Empty if none are configured.
                 */
                final Map<EntityID, EntityConfiguration> trustAnchorECs;


                /**
                 * The trust chain resolve settings.
                 */
                final TrustChainRetrieverSettings settings;


                Config(final Set<EntityID> trustAnchorIDs,
                       final Map<EntityID, EntityConfiguration> trustAnchorECs,
                       final TrustChainRetrieverSettings settings) {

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
         * Creates a new trust chain retriever with default entity configuration and subordinate
         * statement retrievers.
         */
        public DefaultTrustChainRetriever() {
                this(new DefaultEntityStatementRetriever(), new DefaultEntityStatementRetriever());
        }


        /**
         * Creates a new trust chain retriever.
         *
         * @param ecRetriever The entity configuration retriever. Must not be {@code null}.
         * @param ssRetriever The subordinate statement retriever. Must not be {@code null}.
         */
        public DefaultTrustChainRetriever(final EntityConfigurationRetriever ecRetriever,
                                          final SubordinateStatementRetriever ssRetriever) {
                this.ecRetriever = Objects.requireNonNull(ecRetriever);
                this.ssRetriever = Objects.requireNonNull(ssRetriever);
        }


        @Override
        public void initWithTrustAnchorEntityIDs(final Set<EntityID> trustAnchors,
                                                 final TrustChainRetrieverSettings settings) {

                if (CollectionUtils.isEmpty(trustAnchors)) {
                        throw new IllegalArgumentException("The trust anchors must not be empty");
                }

                init(new Config(trustAnchors, Collections.emptyMap(), settings));
        }


        @Override
        public void initWithTrustAnchorEntityConfigurations(final Set<EntityConfiguration> trustAnchorECs,
                                                            final TrustChainRetrieverSettings settings) {

                if (CollectionUtils.isEmpty(trustAnchorECs)) {
                        throw new IllegalArgumentException("The trust anchor entity configurations must not be empty");
                }

                Map<EntityID, EntityConfiguration> taMap = new HashMap<>();
                for (EntityConfiguration ec: trustAnchorECs) {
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
                                      final Set<EntityType> targetEntityTypes,
                                      final Consumer<Throwable> exceptionAccumulator)
                throws UnsupportedEntityTypeException {

                getConfig(); // Make sure the retriever is initialised

                EntityConfiguration targetEC;
                try {
                        targetEC = ecRetriever.fetchEntityConfiguration(target);
                } catch (IOException e) {
                        if (exceptionAccumulator != null) {
                                exceptionAccumulator.accept(new ResolveException(e.getMessage(), e));
                        }
                        return new TrustChainSet();
                }

                if (CollectionUtils.isNotEmpty(targetEntityTypes)) {
                        // Target must support at least one of the specified entity types
                        boolean supported = false;
                        
                        for (EntityType targetEntityType: targetEntityTypes) {
                                if (targetEC.getClaimsSet().getMetadata(targetEntityType) != null) {
                                        supported = true;
                                        break;
                                }
                        }
                        
                        if (!supported) {
                                if (targetEntityTypes.size() == 1) {
                                        throw new UnsupportedEntityTypeException(
                                                "Entity " + target + " is not "
                                                        + targetEntityTypes.iterator().next().getValue());
                                } else {
                                        throw new UnsupportedEntityTypeException(
                                                "Entity " + target + " is not any of "
                                                        + targetEntityTypes);
                                }
                        }
                }

                return retrieve(targetEC, exceptionAccumulator);
        }


        @Override
        public TrustChainSet retrieve(final EntityID target,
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
                for (AnchoredSubordinateStatementChain chain: anchoredChains) {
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
         * Returns {@code true} if early stopping on a {@code trust_anchor_hints} mismatch is
         * enabled (see {@link TrustChainRetrieverSettings#isStopOnNoMatchingTrustAnchorHints}) and
         * the given entity declares {@code trust_anchor_hints} (OpenID Federation 1.0, section
         * 3.1.2) none of which is a configured trust anchor. In that case a trust chain continuing
         * through the entity cannot reach a configured trust anchor and the branch may be pruned.
         * <p>
         * The {@code trust_anchor_hints} claim is optional; if it is absent no conclusion can be
         * drawn and {@code false} is returned.
         *
         * @param ec The entity configuration to check. Must not be {@code null}.
         *
         * @return {@code true} to stop traversing the chain through the entity.
         */
        private boolean prunesByTrustAnchorHints(final EntityConfiguration ec) {

                Config config = getConfig();

                if (!config.settings.isStopOnNoMatchingTrustAnchorHints()) {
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
         * Fetches the subordinate statement(s) about the given subject from its authorities.
         *
         * @param subject              The subject entity. Must not be {@code null}.
         * @param authorities          The authorities from which to fetch subordinate statements
         *                             about the subject. Must contain at least one.
         * @param pathEntities         The entity IDs already on the current path, from the trust
         *                             chain subject up to (and including) the subject of this call.
         *                             Used to detect and break {@code authority_hints} loops. Must
         *                             not be {@code null}.
         * @param partialChain         The current partial (non-anchored) subordinate statement
         *                             chains where newly fetched matching subordinate statements
         *                             can be appended. Empty on the first iteration. Must not be
         *                             {@code null}.
         * @param trustAnchorECs       Working copy of the trust anchor ECs. Must not be
         *                             {@code null}.
         * @param exceptionAccumulator Accumulates exceptions encountered during trust chain
         *                             retrieval. May be {@code null}.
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

                for (EntityID authority: authorities) {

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

                        EntityConfiguration superiorEC = trustAnchorECs.get(authority);

                        if (superiorEC == null) {
                                try {
                                        superiorEC = ecRetriever.fetchEntityConfiguration(authority);
                                } catch (IOException e) {
                                        if (exceptionAccumulator != null) {
                                                exceptionAccumulator.accept(new ResolveException(
                                                        "Couldn't fetch entity configuration from "
                                                                + authority + ": " + e.getMessage(), e));
                                        }
                                        continue;
                                }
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

                        SubordinateStatement subordinateStatement;
                        try {
                                EntityConfiguration finalSuperiorEC = superiorEC;
                                subordinateStatement = ssRetriever.fetchSubordinateStatement(
                                        authority,
                                        ()->{
                                                try {
                                                        return resolveFetchEndpointURI(finalSuperiorEC);
                                                } catch (ResolveException e) {
                                                        if (exceptionAccumulator != null) {
                                                                exceptionAccumulator.accept(e);
                                                        }
                                                        return null;
                                                }
                                        },
                                        subject);
                        } catch (IOException e) {
                                if (exceptionAccumulator != null) {
                                        exceptionAccumulator.accept(e);
                                }
                                continue;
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

                for (List<SubordinateStatement> chain: updatedChains) {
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

                for (List<SubordinateStatement> chain: remainingPartialChains) {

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


        private static boolean isWithinValidityWindow(final EntityConfiguration entityConfiguration,
                                                      final Date now) {

                return entityConfiguration.getClaimsSet().isWithinValidityWindow(now);
        }


        private static ResolveException ecNotWithinValidityWindowException(final EntityID entityID) {

                return new ResolveException("Entity configuration is not within its validity window: " + entityID);
        }


        private static URI resolveFetchEndpointURI(final EntityConfiguration superiorEC)
                throws ResolveException {

                ReadOnlyFederationEntityMetadata authorityMetadata = superiorEC.getClaimsSet().getFederationEntityMetadata();
                if (authorityMetadata == null) {
                        throw new ResolveException("Missing or invalid federation entity metadata for " + superiorEC.getClaimsSet().getIssuerEntityID());
                }

                URI fetchEndpointURI = authorityMetadata.getFetchEndpointURI();
                if (fetchEndpointURI == null) {
                        throw new ResolveException("No federation_fetch_endpoint in metadata for " + superiorEC.getClaimsSet().getIssuerEntityID());
                }

                return fetchEndpointURI;
        }
}
