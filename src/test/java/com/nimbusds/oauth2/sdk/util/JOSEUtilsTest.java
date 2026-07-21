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

package com.nimbusds.oauth2.sdk.util;

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;


class JOSEUtilsTest {

	@Test
	void containsNoneJWSAlgNullCollection() {
                assertFalse(JOSEUtils.containsNoneJWSAlg(null));
        }


	@Test
	void containsNoneJWSAlgEmptyCollection() {
                assertFalse(JOSEUtils.containsNoneJWSAlg(new ArrayList<JWSAlgorithm>()));
        }


	@Test
	void containsNoneJWSAlgValidAlgorithms() {
                assertFalse(JOSEUtils.containsNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.HS256, JWSAlgorithm.ES256)));
        }


	@Test
	void containsNoneJWSAlgWithNullElements() {
                assertFalse(JOSEUtils.containsNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, null, JWSAlgorithm.HS256)));
        }


	@Test
	void containsNoneJWSAlgContainsNone() {
                assertTrue(JOSEUtils.containsNoneJWSAlg(Collections.singletonList(JWSAlgorithm.parse("none"))));
        }


	@Test
	void containsNoneJWSAlgContainsNoneWithOthers() {
                assertTrue(JOSEUtils.containsNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.parse("none"), JWSAlgorithm.HS256)));
        }


	@Test
	void ensureNoNoneJWSAlgNullCollection() {
                JOSEUtils.ensureNoNoneJWSAlg(null);
        }


	@Test
	void ensureNoNoneJWSAlgEmptyCollection() {
                JOSEUtils.ensureNoNoneJWSAlg(new ArrayList<JWSAlgorithm>());
        }


	@Test
	void ensureNoNoneJWSAlgValidAlgorithms() {
                JOSEUtils.ensureNoNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.HS256, JWSAlgorithm.ES256));
        }


	@Test
	void ensureNoNoneJWSAlgWithNullElements() {
                JOSEUtils.ensureNoNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, null, JWSAlgorithm.HS256));
        }


	@Test
	void ensureNoNoneJWSAlgContainsNone() {
                try {
                        JOSEUtils.ensureNoNoneJWSAlg(Collections.singletonList(JWSAlgorithm.parse("none")));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("JWS algorithm must not be none", e.getMessage());
                }
        }


	@Test
	void ensureNoNoneJWSAlgContainsNoneWithOthers() {
                try {
                        JOSEUtils.ensureNoNoneJWSAlg(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.parse("none"), JWSAlgorithm.HS256));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("JWS algorithm must not be none", e.getMessage());
                }
        }


	@Test
	void toStringListNullCollection() {
                List<String> result = JOSEUtils.toStringList(null);
                assertNull(result);
        }


	@Test
	void toStringListEmptyCollection() {
                List<String> result = JOSEUtils.toStringList(new ArrayList<JWSAlgorithm>());
                assertNotNull(result);
                assertTrue(result.isEmpty());
        }


	@Test
	void toStringListSingleJWSAlgorithm() {
                List<String> result = JOSEUtils.toStringList(Collections.singletonList(JWSAlgorithm.RS256));
                assertNotNull(result);
                assertEquals(1, result.size());
                assertEquals("RS256", result.get(0));
        }


	@Test
	void toStringListMultipleJWSAlgorithms() {
                List<String> result = JOSEUtils.toStringList(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.HS256, JWSAlgorithm.ES256));
                assertNotNull(result);
                assertEquals(3, result.size());
                assertEquals("RS256", result.get(0));
                assertEquals("HS256", result.get(1));
                assertEquals("ES256", result.get(2));
        }


	@Test
	void toStringListSingleJWEAlgorithm() {
                List<String> result = JOSEUtils.toStringList(Collections.singletonList(JWEAlgorithm.A128KW));
                assertNotNull(result);
                assertEquals(1, result.size());
                assertEquals("A128KW", result.get(0));
        }


	@Test
	void toStringListMultipleJWEAlgorithms() {
                List<String> result = JOSEUtils.toStringList(Arrays.asList(JWEAlgorithm.ECDH_ES, JWEAlgorithm.ECDH_ES_A128KW, JWEAlgorithm.ECDH_ES_A256KW));
                assertNotNull(result);
                assertEquals(3, result.size());
                assertEquals("ECDH-ES", result.get(0));
                assertEquals("ECDH-ES+A128KW", result.get(1));
                assertEquals("ECDH-ES+A256KW", result.get(2));
        }


	@Test
	void toStringListWithNullElements() {
                List<String> result = JOSEUtils.toStringList(Arrays.asList(JWSAlgorithm.RS256, null, JWSAlgorithm.HS256));
                assertNotNull(result);
                assertEquals(2, result.size());
                assertEquals("RS256", result.get(0));
                assertEquals("HS256", result.get(1));
        }
}