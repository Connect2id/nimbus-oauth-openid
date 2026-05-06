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

package com.nimbusds.oauth2.sdk.util;

import static org.junit.Assert.*;

import com.nimbusds.jose.JWSAlgorithm;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;


public class JOSEUtilsTest {

        @Test
        public void testEnsureNoNoneJWSAlg_nullCollection() {
                JOSEUtils.ensureNoNoneJWSAlg(null);
        }

        @Test
        public void testEnsureNoNoneJWSAlg_emptyCollection() {
                JOSEUtils.ensureNoNoneJWSAlg(new ArrayList<JWSAlgorithm>());
        }

        @Test
        public void testEnsureNoNoneJWSAlg_validAlgorithms() {
                JOSEUtils.ensureNoNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.HS256, JWSAlgorithm.ES256));
        }

        @Test
        public void testEnsureNoNoneJWSAlg_withNullElements() {
                JOSEUtils.ensureNoNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, null, JWSAlgorithm.HS256));
        }

        @Test
        public void testEnsureNoNoneJWSAlg_containsNone() {
                try {
                        JOSEUtils.ensureNoNoneJWSAlg(Collections.singletonList(JWSAlgorithm.parse("none")));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("JWS algorithm must not be none", e.getMessage());
                }
        }

        @Test
        public void testEnsureNoNoneJWSAlg_containsNoneWithOthers() {
                try {
                        JOSEUtils.ensureNoNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.parse("none"), JWSAlgorithm.HS256));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("JWS algorithm must not be none", e.getMessage());
                }
        }
}