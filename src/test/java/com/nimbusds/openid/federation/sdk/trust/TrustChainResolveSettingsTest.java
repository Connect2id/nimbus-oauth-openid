/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2024, Connect2id Ltd and contributors.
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

import org.junit.Test;

import static org.junit.Assert.*;

public class TrustChainResolveSettingsTest {


        @Test
        public void testConstants() {

                assertEquals(3, TrustChainResolveSettings.DEFAULT_MAX_PATH_LENGTH);
                assertEquals(2, TrustChainResolveSettings.DEFAULT_MAX_AUTHORITY_HINTS);

                assertEquals(TrustChainResolveSettings.DEFAULT_MAX_PATH_LENGTH, TrustChainResolveSettings.DEFAULT.getMaxPathLength());
                assertEquals(TrustChainResolveSettings.DEFAULT_MAX_AUTHORITY_HINTS, TrustChainResolveSettings.DEFAULT.getMaxAuthorityHints());
                assertFalse(TrustChainResolveSettings.DEFAULT.isStopOnNoMatchingTrustAnchorHints());
        }


        @Test
        public void testWithSpecifiedValues() {

                int maxPathLength = 5;
                int maxAuthorityHints = 3;

                TrustChainResolveSettings limits = new TrustChainResolveSettings.Builder()
                        .maxPathLength(maxPathLength)
                        .maxAuthorityHints(maxAuthorityHints)
                        .build();
                assertEquals(maxPathLength, limits.getMaxPathLength());
                assertEquals(maxAuthorityHints, limits.getMaxAuthorityHints());
                assertFalse(limits.isStopOnNoMatchingTrustAnchorHints());
        }


        @Test
        public void testStopOnNoMatchingTrustAnchorHints() {

                assertEquals(
                        TrustChainResolveSettings.DEFAULT_STOP_ON_NO_MATCHING_TRUST_ANCHOR_HINTS,
                        TrustChainResolveSettings.DEFAULT.isStopOnNoMatchingTrustAnchorHints()
                );

                TrustChainResolveSettings enabled = new TrustChainResolveSettings.Builder()
                        .stopOnNoMatchingTrustAnchorHints(true)
                        .build();
                assertTrue(enabled.isStopOnNoMatchingTrustAnchorHints());

                TrustChainResolveSettings disabled = new TrustChainResolveSettings.Builder()
                        .stopOnNoMatchingTrustAnchorHints(false)
                        .build();
                assertFalse(disabled.isStopOnNoMatchingTrustAnchorHints());
        }


        @Test
        public void testBuilder_fromExistingSettings() {

                TrustChainResolveSettings custom = new TrustChainResolveSettings.Builder()
                        .maxPathLength(5)
                        .maxAuthorityHints(3)
                        .stopOnNoMatchingTrustAnchorHints(true)
                        .build();

                TrustChainResolveSettings copy = new TrustChainResolveSettings.Builder(custom).build();

                assertEquals(custom.getMaxPathLength(), copy.getMaxPathLength());
                assertEquals(custom.getMaxAuthorityHints(), copy.getMaxAuthorityHints());
                assertEquals(custom.isStopOnNoMatchingTrustAnchorHints(), copy.isStopOnNoMatchingTrustAnchorHints());
        }


        @Test
        public void testIllegalMaxPathLength() {

                try {
                        new TrustChainResolveSettings.Builder()
                                .maxPathLength(-1)
                                .build();
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The max path length must be non-negative", e.getMessage());
                }
        }


        @Test
        public void testIllegalMaxAuthorityHints() {

                try {
                        new TrustChainResolveSettings.Builder()
                                .maxAuthorityHints(0)
                                .build();
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The max authority hints must be positive", e.getMessage());
                }
        }
}