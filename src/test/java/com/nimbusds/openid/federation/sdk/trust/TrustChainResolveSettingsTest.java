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
        }


        @Test
        public void testWithSpecifiedValues() {

                int maxPathLength = 5;
                int maxAuthorityHints = 3;

                TrustChainResolveSettings limits = new TrustChainResolveSettings(maxPathLength, maxAuthorityHints);
                assertEquals(maxPathLength, limits.getMaxPathLength());
                assertEquals(maxAuthorityHints, limits.getMaxAuthorityHints());
        }


        @Test
        public void testIllegalMaxPathLength() {

                try {
                        new TrustChainResolveSettings(-1, TrustChainResolveSettings.DEFAULT_MAX_AUTHORITY_HINTS);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The max path length must be non-negative", e.getMessage());
                }
        }


        @Test
        public void testIllegalMaxAuthorityHints() {

                try {
                        new TrustChainResolveSettings(TrustChainResolveSettings.DEFAULT_MAX_PATH_LENGTH, 0);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The max authority hints must be positive", e.getMessage());
                }
        }
}