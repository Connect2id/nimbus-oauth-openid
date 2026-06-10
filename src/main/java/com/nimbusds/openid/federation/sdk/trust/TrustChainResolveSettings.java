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


/**
 * Trust chain resolve settings.
 */
@Immutable
public final class TrustChainResolveSettings {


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
        public static final boolean DEFAULT_FOLLOW_TRUST_ANCHOR_HINTS = false;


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
        private final boolean followTrustAnchorHints;


        /**
         * The default trust chain resolve settings.
         */
        public static final TrustChainResolveSettings DEFAULT = new TrustChainResolveSettings();


        /**
         * Creates a new trust chain resolve settings instance with the default
         * maximum allowed path length and authority hints.
         */
        private TrustChainResolveSettings() {
                this(DEFAULT_MAX_PATH_LENGTH, DEFAULT_MAX_AUTHORITY_HINTS, DEFAULT_FOLLOW_TRUST_ANCHOR_HINTS);
        }


        /**
         * Creates a new trust chain resolve settings instance with the default
         * {@code trust_anchor_hints} policy (no early stop).
         *
         * @param maxPathLength     The maximum allowed path length between the
         *                          trust anchor and the trust chain subject.
         *                          Must be non-negative.
         * @param maxAuthorityHints The maximum allowed number of entity IDs in
         *                          {@code authority_hints} of Entity
         *                          Configurations. Must be positive.
         */
        public TrustChainResolveSettings(final int maxPathLength, final int maxAuthorityHints) {
                this(maxPathLength, maxAuthorityHints, DEFAULT_FOLLOW_TRUST_ANCHOR_HINTS);
        }


        /**
         * Creates a new trust chain resolve settings instance.
         *
         * @param maxPathLength                  The maximum allowed path length
         *                                       between the trust anchor and the
         *                                       trust chain subject. Must be
         *                                       non-negative.
         * @param maxAuthorityHints              The maximum allowed number of
         *                                       entity IDs in
         *                                       {@code authority_hints} of Entity
         *                                       Configurations. Must be positive.
         * @param followTrustAnchorHints
         *                          {@code true} to stop traversing a trust
         *                          chain branch when an entity declares
         *                          {@code trust_anchor_hints} none of which is
         *                          a configured trust anchor.
         */
        public TrustChainResolveSettings(final int maxPathLength,
                                         final int maxAuthorityHints,
                                         final boolean followTrustAnchorHints) {
                if (maxPathLength < 0) {
                        throw new IllegalArgumentException("The max path length must be non-negative");
                }
                this.maxPathLength = maxPathLength;
                if (maxAuthorityHints < 1) {
                        throw new IllegalArgumentException("The max authority hints must be positive");
                }
                this.maxAuthorityHints = maxAuthorityHints;
                this.followTrustAnchorHints = followTrustAnchorHints;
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
        public boolean isFollowTrustAnchorHints() {
                return followTrustAnchorHints;
        }
}
