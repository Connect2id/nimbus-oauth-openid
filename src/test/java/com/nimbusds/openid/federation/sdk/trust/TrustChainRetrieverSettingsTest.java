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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class TrustChainRetrieverSettingsTest {


	@Test
	void constants() {

                assertEquals(3, TrustChainRetrieverSettings.DEFAULT_MAX_PATH_LENGTH);
                assertEquals(2, TrustChainRetrieverSettings.DEFAULT_MAX_AUTHORITY_HINTS);

                assertEquals(TrustChainRetrieverSettings.DEFAULT_MAX_PATH_LENGTH, TrustChainRetrieverSettings.DEFAULT.getMaxPathLength());
                assertEquals(TrustChainRetrieverSettings.DEFAULT_MAX_AUTHORITY_HINTS, TrustChainRetrieverSettings.DEFAULT.getMaxAuthorityHints());
                assertFalse(TrustChainRetrieverSettings.DEFAULT.isStopOnNoMatchingTrustAnchorHints());
        }


	@Test
	void withSpecifiedValues() {

                int maxPathLength = 5;
                int maxAuthorityHints = 3;

                TrustChainRetrieverSettings limits = new TrustChainRetrieverSettings.Builder()
                        .maxPathLength(maxPathLength)
                        .maxAuthorityHints(maxAuthorityHints)
                        .build();
                assertEquals(maxPathLength, limits.getMaxPathLength());
                assertEquals(maxAuthorityHints, limits.getMaxAuthorityHints());
                assertFalse(limits.isStopOnNoMatchingTrustAnchorHints());
        }


	@Test
	void stopOnNoMatchingTrustAnchorHints() {

                assertEquals(
                        TrustChainRetrieverSettings.DEFAULT_STOP_ON_NO_MATCHING_TRUST_ANCHOR_HINTS,
                        TrustChainRetrieverSettings.DEFAULT.isStopOnNoMatchingTrustAnchorHints()
                );

                TrustChainRetrieverSettings enabled = new TrustChainRetrieverSettings.Builder()
                        .stopOnNoMatchingTrustAnchorHints(true)
                        .build();
                assertTrue(enabled.isStopOnNoMatchingTrustAnchorHints());

                TrustChainRetrieverSettings disabled = new TrustChainRetrieverSettings.Builder()
                        .stopOnNoMatchingTrustAnchorHints(false)
                        .build();
                assertFalse(disabled.isStopOnNoMatchingTrustAnchorHints());
        }


	@Test
	void builderFromExistingSettings() {

                TrustChainRetrieverSettings custom = new TrustChainRetrieverSettings.Builder()
                        .maxPathLength(5)
                        .maxAuthorityHints(3)
                        .stopOnNoMatchingTrustAnchorHints(true)
                        .build();

                TrustChainRetrieverSettings copy = new TrustChainRetrieverSettings.Builder(custom).build();

                assertEquals(custom.getMaxPathLength(), copy.getMaxPathLength());
                assertEquals(custom.getMaxAuthorityHints(), copy.getMaxAuthorityHints());
                assertEquals(custom.isStopOnNoMatchingTrustAnchorHints(), copy.isStopOnNoMatchingTrustAnchorHints());
        }


	@Test
	void illegalMaxPathLength() {

                try {
                        new TrustChainRetrieverSettings.Builder()
                                .maxPathLength(-1)
                                .build();
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The max path length must be non-negative", e.getMessage());
                }
        }


	@Test
	void illegalMaxAuthorityHints() {

                try {
                        new TrustChainRetrieverSettings.Builder()
                                .maxAuthorityHints(0)
                                .build();
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The max authority hints must be positive", e.getMessage());
                }
        }
}