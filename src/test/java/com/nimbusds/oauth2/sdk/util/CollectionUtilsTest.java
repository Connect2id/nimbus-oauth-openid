/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2021, Connect2id Ltd and contributors.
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


import org.junit.Test;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;


public class CollectionUtilsTest {


        @Test
        public void testContains() {
		
		Collection<String> collection = Arrays.asList("a", "b", "c");
		
		assertTrue(CollectionUtils.contains(collection, "a"));
		assertTrue(CollectionUtils.contains(collection, "b"));
		assertTrue(CollectionUtils.contains(collection, "c"));
		assertFalse(CollectionUtils.contains(collection, "d"));
		assertFalse(CollectionUtils.contains(collection, null));
	}


        @Test
        public void testContains_null() {
		
		assertFalse(CollectionUtils.contains(null, "d"));
		assertFalse(CollectionUtils.contains(null, null));
	}


        @Test
        public void testIntersect() {
		
		assertFalse(CollectionUtils.intersect(null, null));
		assertFalse(CollectionUtils.intersect(null, Collections.emptySet()));
		assertFalse(CollectionUtils.intersect(Collections.emptySet(), Collections.emptySet()));
		assertFalse(CollectionUtils.intersect(Collections.emptySet(), null));
		
		assertTrue(CollectionUtils.intersect(Collections.singleton("1"), Collections.singleton("1")));
		assertTrue(CollectionUtils.intersect(new HashSet<>(Arrays.asList("1", "2")), new HashSet<>(Arrays.asList("2", "3"))));
		
		assertFalse(CollectionUtils.intersect(new HashSet<>(Arrays.asList("1", "2")), new HashSet<>(Arrays.asList("3", "4"))));
		assertFalse(CollectionUtils.intersect(Collections.singleton("1"), Collections.singleton("2")));
	}


	@Test
	public void testIsEmpty_null() {

		assertTrue(CollectionUtils.isEmpty(null));
	}


	@Test
	public void testIsEmpty_empty() {

		assertTrue(CollectionUtils.isEmpty(Collections.emptyList()));
		assertTrue(CollectionUtils.isEmpty(Collections.emptySet()));
	}


	@Test
	public void testIsEmpty_nonEmpty() {

		assertFalse(CollectionUtils.isEmpty(Collections.singleton("a")));
		assertFalse(CollectionUtils.isEmpty(Arrays.asList("a", "b")));
	}


	@Test
	public void testIsNotEmpty_null() {

		assertFalse(CollectionUtils.isNotEmpty(null));
	}


	@Test
	public void testIsNotEmpty_empty() {

		assertFalse(CollectionUtils.isNotEmpty(Collections.emptyList()));
		assertFalse(CollectionUtils.isNotEmpty(Collections.emptySet()));
	}


	@Test
	public void testIsNotEmpty_nonEmpty() {

		assertTrue(CollectionUtils.isNotEmpty(Collections.singleton("a")));
		assertTrue(CollectionUtils.isNotEmpty(Arrays.asList("a", "b")));
	}


	@Test
	public void testEnsureNonNullItems_null() {

		CollectionUtils.ensureNonNullItems(null);
	}


	@Test
	public void testEnsureNonNullItems_noNullItems() {

		CollectionUtils.ensureNonNullItems(Arrays.asList("a", "b", "c"));
		CollectionUtils.ensureNonNullItems(Collections.emptyList());
	}


	@Test(expected = IllegalArgumentException.class)
	public void testEnsureNonNullItems_withNullItems() {

		CollectionUtils.ensureNonNullItems(Arrays.asList("a", null, "c"));
	}
}
