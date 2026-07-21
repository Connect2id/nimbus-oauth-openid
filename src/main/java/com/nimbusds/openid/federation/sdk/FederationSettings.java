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

package com.nimbusds.openid.federation.sdk;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JOSEUtils;
import com.nimbusds.oauth2.sdk.util.MapUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.trust.TrustChainResolver;
import com.nimbusds.openid.federation.sdk.trust.TrustChainRetrieverSettings;
import net.jcip.annotations.Immutable;

import java.util.*;


/**
 * Federation settings.
 * <p>
 * Configures trust anchors, permitted JWS algorithms for federation JWT signature verification, and
 * trust chain retrieval limits for use with {@link TrustChainResolver} and related federation trust
 * components.
 */
@Immutable
public final class FederationSettings {


        /**
         * The default JWS algorithm.
         */
        public static final JWSAlgorithm DEFAULT_JWS_ALG = JWSAlgorithm.RS256;


        /**
         * The default permitted JWS algorithms (RS256 only).
         */
        public static final List<JWSAlgorithm> DEFAULT_PERMITTED_JWS_ALGS = Collections.singletonList(DEFAULT_JWS_ALG);


        /**
         * The trust anchors with their public JWK sets, {@code null} if trust anchor entity
         * configurations are configured instead.
         */
        private final Map<EntityID, JWKSet> trustAnchors;


        /**
         * The trust anchor entity configurations, {@code null} if trust anchors with JWK sets are
         * configured instead.
         */
        private final Map<EntityID, EntityConfiguration> trustAnchorEntityConfigurations;


        /**
         * The permitted JWS algorithms.
         */
        private final List<JWSAlgorithm> permittedJWSAlgs;


        /**
         * The trust chain retriever settings.
         */
        private final TrustChainRetrieverSettings trustChainRetrieverSettings;


        /**
         * Creates new federation settings.
         *
         * @param trustAnchors                    The trust anchors with their public JWK sets,
         *                                        {@code null} if trust anchor entity configurations
         *                                        are configured.
         * @param trustAnchorEntityConfigurations The trust anchor entity configurations,
         *                                        {@code null} if trust anchors with JWK sets are
         *                                        configured.
         * @param permittedJWSAlgs                The permitted JWS algorithms. Must not be empty or
         *                                        contain {@code null} items.
         * @param trustChainRetrieverSettings     The trust chain retriever settings. Must not be
         *                                        {@code null}.
         */
        private FederationSettings(final Map<EntityID, JWKSet> trustAnchors,
                                   final Map<EntityID, EntityConfiguration> trustAnchorEntityConfigurations,
                                   final List<JWSAlgorithm> permittedJWSAlgs,
                                   final TrustChainRetrieverSettings trustChainRetrieverSettings) {

                this.trustAnchors = trustAnchors;
                this.trustAnchorEntityConfigurations = trustAnchorEntityConfigurations;
                this.permittedJWSAlgs = validatePermittedJWSAlgs(permittedJWSAlgs);
                this.trustChainRetrieverSettings = Objects.requireNonNull(trustChainRetrieverSettings);
        }


        /**
         * Returns the trust anchors with their public JWK sets.
         *
         * @return The trust anchors, {@code null} if trust anchor entity configurations are
         * configured instead.
         */
        public Map<EntityID, JWKSet> getTrustAnchors() {

                return trustAnchors;
        }


        /**
         * Returns the trust anchor entity configurations.
         *
         * @return The trust anchor entity configurations, {@code null} if trust anchors with JWK
         * sets are configured instead.
         */
        public Map<EntityID, EntityConfiguration> getTrustAnchorEntityConfigurations() {

                return trustAnchorEntityConfigurations;
        }


        /**
         * Returns the permitted JWS algorithms.
         *
         * @return The permitted JWS algorithms.
         */
        public List<JWSAlgorithm> getPermittedJWSAlgs() {

                return permittedJWSAlgs;
        }


        /**
         * Returns the trust chain retriever settings.
         *
         * @return The trust chain retriever settings.
         */
        public TrustChainRetrieverSettings getTrustChainRetrieverSettings() {

                return trustChainRetrieverSettings;
        }


        private static List<JWSAlgorithm> validatePermittedJWSAlgs(final List<JWSAlgorithm> permittedJWSAlgs) {

                if (CollectionUtils.isEmpty(permittedJWSAlgs)) {
                        throw new IllegalArgumentException("The permitted JWS algorithms must not be empty");
                }

                CollectionUtils.ensureNonNullItems(permittedJWSAlgs);
                JOSEUtils.ensureNoNoneJWSAlg(permittedJWSAlgs);

                Set<JWSAlgorithm> uniqueAlgs = new HashSet<>();
                for (JWSAlgorithm alg: permittedJWSAlgs) {
                        if (!uniqueAlgs.add(alg)) {
                                throw new IllegalArgumentException("Duplicate JWS algorithm: " + alg);
                        }
                }

                return Collections.unmodifiableList(new ArrayList<>(permittedJWSAlgs));
        }


        /**
         * Builder for constructing federation settings.
         */
        public static class Builder {


                private Map<EntityID, JWKSet> trustAnchors;


                private Map<EntityID, EntityConfiguration> trustAnchorEntityConfigurations;


                private List<JWSAlgorithm> permittedJWSAlgs;


                private TrustChainRetrieverSettings trustChainRetrieverSettings = TrustChainRetrieverSettings.DEFAULT;


                /**
                 * Creates a new federation settings builder for the specified trust anchors.
                 *
                 * @param trustAnchors The trust anchors with their public JWK sets. Must not be
                 *                     empty. Values must not be {@code null}.
                 */
                public Builder(final Map<EntityID, JWKSet> trustAnchors) {

                        if (MapUtils.isEmpty(trustAnchors)) {
                                throw new IllegalArgumentException("The trust anchors must not be empty");
                        }

                        ensureNonNullTrustAnchorJWKSets(trustAnchors);
                        this.trustAnchors = new HashMap<>(trustAnchors);
                }


                /**
                 * Creates a new federation settings builder for the specified trust anchor entity
                 * configurations.
                 *
                 * @param trustAnchorEntityConfigurations The trust anchor entity configurations.
                 *                                        Must not be empty.
                 */
                public Builder(final Set<EntityConfiguration> trustAnchorEntityConfigurations) {

                        this.trustAnchorEntityConfigurations = toTrustAnchorECMap(trustAnchorEntityConfigurations);
                }


                /**
                 * Sets the permitted JWS algorithms.
                 *
                 * @param permittedJWSAlgs The permitted JWS algorithms. Must not be empty or
                 *                         contain {@code null} items.
                 *
                 * @return This builder.
                 */
                public Builder permittedJWSAlgs(final List<JWSAlgorithm> permittedJWSAlgs) {

                        if (CollectionUtils.isEmpty(permittedJWSAlgs)) {
                                return this;
                        }

                        this.permittedJWSAlgs = new ArrayList<>(permittedJWSAlgs);
                        return this;
                }


                /**
                 * Sets the trust chain retriever settings.
                 *
                 * @param trustChainRetrieverSettings The trust chain retriever settings. Must not
                 *                                    be {@code null}.
                 *
                 * @return This builder.
                 */
                public Builder trustChainRetrieverSettings(
                        final TrustChainRetrieverSettings trustChainRetrieverSettings) {

                        this.trustChainRetrieverSettings = Objects.requireNonNull(trustChainRetrieverSettings);
                        return this;
                }


                /**
                 * Builds new federation settings.
                 *
                 * @return The federation settings.
                 */
                public FederationSettings build() {

                        List<JWSAlgorithm> algs = CollectionUtils.isEmpty(permittedJWSAlgs)
                                ? DEFAULT_PERMITTED_JWS_ALGS
                                : permittedJWSAlgs;

                        return new FederationSettings(
                                trustAnchors,
                                trustAnchorEntityConfigurations,
                                algs,
                                trustChainRetrieverSettings);
                }


                private static Map<EntityID, EntityConfiguration> toTrustAnchorECMap(
                        final Set<EntityConfiguration> trustAnchorEntityConfigurations) {

                        if (CollectionUtils.isEmpty(trustAnchorEntityConfigurations)) {
                                throw new IllegalArgumentException(
                                        "The trust anchor entity configurations must not be empty");
                        }

                        Map<EntityID, EntityConfiguration> map = new HashMap<>();

                        for (EntityConfiguration ec: trustAnchorEntityConfigurations) {
                                EntityID anchorID = ec.getClaimsSet().getSubjectEntityID();

                                if (ec.getClaimsSet().getJWKSet() == null) {
                                        throw new IllegalArgumentException(
                                                "The trust anchor entity configuration must contain a JWK set: "
                                                        + anchorID);
                                }

                                if (map.put(anchorID, ec) != null) {
                                        throw new IllegalArgumentException(
                                                "Duplicate trust anchor entity ID: " + anchorID);
                                }
                        }

                        return map;
                }


                private static void ensureNonNullTrustAnchorJWKSets(final Map<EntityID, JWKSet> trustAnchors) {

                        for (Map.Entry<EntityID, JWKSet> en: trustAnchors.entrySet()) {
                                if (en.getValue() == null) {
                                        throw new IllegalArgumentException(
                                                "The trust anchors map must not contain null JWK sets");
                                }
                        }
                }
        }
}
