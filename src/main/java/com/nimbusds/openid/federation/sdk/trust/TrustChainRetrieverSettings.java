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


import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Trust chain retriever settings.
 *
 * <p>Controls how {@link TrustChainRetriever} traverses the federation graph
 * when fetching trust chains (path length, authority hints, early abort).
 */
@Immutable
public final class TrustChainRetrieverSettings {


        /**
         * The default maximum allowed path length between the trust anchor and
         * the trust chain subject.
         */
        public static final int DEFAULT_MAX_PATH_LENGTH = 3;


        /**
         * The default maximum allowed number of entity IDs in
         * {@code authority_hints} of Entity Configurations.
         */
        public static final int DEFAULT_MAX_AUTHORITY_HINTS = 2;


        /**
         * The default policy for stopping the traversal of a trust chain
         * branch when an entity declares {@code trust_anchor_hints} that don't
         * include any of the configured trust anchors.
         */
        public static final boolean DEFAULT_STOP_ON_NO_MATCHING_TRUST_ANCHOR_HINTS = false;


        /**
         * The default trust chain retriever settings.
         */
        public static final TrustChainRetrieverSettings DEFAULT = new Builder().build();


        /**
         * The maximum allowed path length between the trust anchor and the
         * trust chain subject.
         */
        private final int maxPathLength;


        /**
         * The maximum allowed number of entity IDs in the
         * {@code authority_hints} of Entity Configurations.
         */
        private final int maxAuthorityHints;


        /**
         * {@code true} to stop traversing a trust chain branch when an entity
         * declares {@code trust_anchor_hints} (OpenID Federation 1.0, section
         * 3.1.2) none of which is a configured trust anchor.
         */
        private final boolean stopOnNoMatchingTrustAnchorHints;


        /**
         * Creates a new trust chain retriever settings instance.
         *
         * @param maxPathLength         The maximum allowed path length between
         *                              the trust anchor and the trust chain
         *                              subject. Must be non-negative.
         * @param maxAuthorityHints     The maximum allowed number of entity IDs
         *                              in {@code authority_hints} of Entity
         *                              Configurations. Must be positive.
         * @param stopOnNoMatchingTrustAnchorHints
         *                              {@code true} to stop traversing a trust
         *                              chain branch when an entity declares
         *                              {@code trust_anchor_hints} none of which is
         *                              a configured trust anchor.
         */
        private TrustChainRetrieverSettings(final int maxPathLength,
                                          final int maxAuthorityHints,
                                          final boolean stopOnNoMatchingTrustAnchorHints) {
                if (maxPathLength < 0) {
                        throw new IllegalArgumentException("The max path length must be non-negative");
                }
                this.maxPathLength = maxPathLength;
                if (maxAuthorityHints < 1) {
                        throw new IllegalArgumentException("The max authority hints must be positive");
                }
                this.maxAuthorityHints = maxAuthorityHints;
                this.stopOnNoMatchingTrustAnchorHints = stopOnNoMatchingTrustAnchorHints;
        }


        /**
         * Returns the maximum allowed path length between the trust anchor and
         * the trust chain subject.
         *
         * @return The maximum allowed path length.
         */
        public int getMaxPathLength() {
                return maxPathLength;
        }


        /**
         * Returns the maximum allowed number of entity IDs in the
         * {@code authority_hints} of Entity Configurations.
         *
         * @return The maximum allowed authority hints.
         */
        public int getMaxAuthorityHints() {
                return maxAuthorityHints;
        }


        /**
         * Returns the policy for stopping the traversal of a trust chain branch
         * when an entity declares {@code trust_anchor_hints} that don't include
         * any of the configured trust anchors.
         *
         * <p>This is a soft (best-effort) optimisation to abort a chain early
         * instead of fetching it in full only to find it useless. It is
         * suitable for mostly static federations; in very dynamic federations
         * it may prune branches that would otherwise resolve, so it defaults to
         * {@code false}.
         *
         * @return {@code true} to stop traversing a branch when an entity's
         *         {@code trust_anchor_hints} exclude all configured trust
         *         anchors, {@code false} to always traverse the full chain.
         */
        public boolean isStopOnNoMatchingTrustAnchorHints() {
                return stopOnNoMatchingTrustAnchorHints;
        }


        /**
         * Builder for constructing trust chain retriever settings.
         */
        public static class Builder {


                /**
                 * The maximum allowed path length between the trust anchor and
                 * the trust chain subject.
                 */
                private int maxPathLength = DEFAULT_MAX_PATH_LENGTH;


                /**
                 * The maximum allowed number of entity IDs in the
                 * {@code authority_hints} of Entity Configurations.
                 */
                private int maxAuthorityHints = DEFAULT_MAX_AUTHORITY_HINTS;


                /**
                 * {@code true} to stop traversing a trust chain branch when an
                 * entity declares {@code trust_anchor_hints} none of which is a
                 * configured trust anchor.
                 */
                private boolean stopOnNoMatchingTrustAnchorHints = DEFAULT_STOP_ON_NO_MATCHING_TRUST_ANCHOR_HINTS;


                /**
                 * Creates a new trust chain retriever settings builder with
                 * default values.
                 */
                public Builder() {
                }


                /**
                 * Creates a new trust chain retriever settings builder from the
                 * specified settings.
                 *
                 * @param settings The trust chain retriever settings. Must not be
                 *                 {@code null}.
                 */
                public Builder(final TrustChainRetrieverSettings settings) {
                        Objects.requireNonNull(settings);
                        this.maxPathLength = settings.getMaxPathLength();
                        this.maxAuthorityHints = settings.getMaxAuthorityHints();
                        this.stopOnNoMatchingTrustAnchorHints = settings.isStopOnNoMatchingTrustAnchorHints();
                }


                /**
                 * Sets the maximum allowed path length between the trust anchor
                 * and the trust chain subject.
                 *
                 * @param maxPathLength The maximum allowed path length. Must be
                 *                      non-negative.
                 *
                 * @return This builder.
                 */
                public Builder maxPathLength(final int maxPathLength) {
                        this.maxPathLength = maxPathLength;
                        return this;
                }


                /**
                 * Sets the maximum allowed number of entity IDs in the
                 * {@code authority_hints} of Entity Configurations.
                 *
                 * @param maxAuthorityHints The maximum allowed authority hints.
                 *                          Must be positive.
                 *
                 * @return This builder.
                 */
                public Builder maxAuthorityHints(final int maxAuthorityHints) {
                        this.maxAuthorityHints = maxAuthorityHints;
                        return this;
                }


                /**
                 * Sets the policy for stopping the traversal of a trust chain
                 * branch when an entity declares {@code trust_anchor_hints} none
                 * of which is a configured trust anchor.
                 *
                 * @param stopOnNoMatchingTrustAnchorHints {@code true} to stop traversing
                 *                               a branch on excluded trust
                 *                               anchors, {@code false} to always
                 *                               traverse the full chain.
                 *
                 * @return This builder.
                 */
                public Builder stopOnNoMatchingTrustAnchorHints(final boolean stopOnNoMatchingTrustAnchorHints) {
                        this.stopOnNoMatchingTrustAnchorHints = stopOnNoMatchingTrustAnchorHints;
                        return this;
                }


                /**
                 * Builds a new trust chain retriever settings instance.
                 *
                 * @return The trust chain retriever settings.
                 */
                public TrustChainRetrieverSettings build() {
                        try {
                                return new TrustChainRetrieverSettings(maxPathLength, maxAuthorityHints, stopOnNoMatchingTrustAnchorHints);
                        } catch (IllegalArgumentException e) {
                                throw new IllegalStateException(e.getMessage(), e);
                        }
                }
        }
}
