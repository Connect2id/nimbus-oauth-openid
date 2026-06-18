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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators.util;


import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.AddOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.DefaultOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.SubsetOfOperator;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.*;


public class UtilsTest {


	@Test
	public void testEnsureOperatorIsConfigured_set() {
		Utils.ensureOperatorIsConfigured("value");
	}


	@Test
	public void testEnsureOperatorIsConfigured_null() {
		try {
			Utils.ensureOperatorIsConfigured(null);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}
	}


	@Test
	public void testCastForMerge_success() throws PolicyViolationException {
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));
		assertEquals(subsetOf, Utils.castForMerge(subsetOf, SubsetOfOperator.class));
	}


	@Test
	public void testCastForMerge_wrongType() {
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));
		try {
			Utils.castForMerge(subsetOf, DefaultOperator.class);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The policy must be " + DefaultOperator.class.getName(), e.getMessage());
		}
	}


	@Test
	public void testCastForMerge_nullOperator() throws PolicyViolationException {
		try {
			Utils.castForMerge(null, SubsetOfOperator.class);
			fail();
		} catch (NullPointerException e) {
			assertNull(e.getMessage());
		}
	}


	@Test
	public void testGetOperatorByType_null() {

		assertNull(Utils.getOperatorByType(null, SubsetOfOperator.class));
	}


	@Test
	public void testGetOperatorByType_one() {

		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));

		assertEquals(subsetOf, Utils.getOperatorByType(Collections.singletonList(subsetOf), SubsetOfOperator.class));
	}


	@Test
	public void testGetOperatorByType_noneFound() {

		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));

		assertNull(Utils.getOperatorByType(Collections.singletonList((Operator) subsetOf), DefaultOperator.class));
	}


	@Test
	public void testGetOperatorByType_nullItemsInList() {
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));
		List<Operator> opList = Arrays.asList(null, subsetOf, null);
		assertEquals(subsetOf, Utils.getOperatorByType(opList, SubsetOfOperator.class));
	}


	@Test
	public void testGetOperatorByType_nullItemsInList_noneFound() {
		List<Operator> opList = Arrays.asList(null, null);
		assertNull(Utils.getOperatorByType(opList, SubsetOfOperator.class));
	}


	@Test
	public void testGetOperatorByType_2args_foundFirst() throws PolicyViolationException {

		AddOperator add = AddOperator.create(Arrays.asList("A", "B"));
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("A", "B"));

		assertEquals(add, Utils.getOperatorByType(add, subsetOf, AddOperator.class));
	}


	@Test
	public void testGetOperatorByType_2args_foundSecond() throws PolicyViolationException {

		AddOperator add = AddOperator.create(Arrays.asList("A", "B"));
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("A", "B"));

		assertEquals(subsetOf, Utils.getOperatorByType(add, subsetOf, SubsetOfOperator.class));
	}


	@Test
	public void testGetOperatorByType_2args_noneFound() {

		AddOperator add = AddOperator.create(Arrays.asList("A", "B"));
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("A", "B"));

		try {
			Utils.getOperatorByType(add, subsetOf, DefaultOperator.class);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unexpected operators", e.getMessage());
		}
	}


	@Test
	public void testGetOperatorByType_2args_nullFirst_foundSecond() throws PolicyViolationException {
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("A", "B"));
		assertEquals(subsetOf, Utils.getOperatorByType(null, subsetOf, SubsetOfOperator.class));
	}


	@Test
	public void testGetOperatorByType_2args_foundFirst_nullSecond() throws PolicyViolationException {
		AddOperator add = AddOperator.create(Arrays.asList("A", "B"));
		assertEquals(add, Utils.getOperatorByType(add, null, AddOperator.class));
	}


	@Test
	public void testGetOperatorByType_2args_nullBoth() {
		try {
			Utils.getOperatorByType(null, null, DefaultOperator.class);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unexpected operators", e.getMessage());
		}
	}


	@Test
	public void testConfiguredOperatorValueToList() throws PolicyViolationException {
		List<String> value = Arrays.asList("openid", "email");
		assertEquals(value, Utils.configuredOperatorValueToList(value));
	}


	@Test
	public void testConfiguredOperatorValueToList_wrongType() {
		try {
			Utils.configuredOperatorValueToList("openid");
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The configured operator value is not an array", e.getMessage());
		}
	}


	@Test
	public void testConfiguredOperatorValueToList_null() {
		try {
			Utils.configuredOperatorValueToList(null);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The configured operator value is not an array", e.getMessage());
		}
	}


	@Test
	public void testIsSubset() {
		assertTrue(Utils.isSubset(
			Arrays.asList("openid", "email"),
			Arrays.asList("openid", "profile", "email")));

		assertTrue(Utils.isSubset(
			Collections.emptyList(),
			Arrays.asList("openid", "profile", "email")));

		assertFalse(Utils.isSubset(
			Arrays.asList("openid", "address"),
			Arrays.asList("openid", "profile", "email")));
	}


	@Test(expected = NullPointerException.class)
	public void testIsSubset_nullFirst() {
		Utils.isSubset(null, Collections.emptyList());
	}


	@Test(expected = NullPointerException.class)
	public void testIsSubset_nullSecond() {
		Utils.isSubset(Collections.emptyList(), null);
	}


	@Test
	public void testIsSuperset() {
		assertTrue(Utils.isSuperset(
			Arrays.asList("openid", "profile", "email"),
			Arrays.asList("openid", "email")));

		assertTrue(Utils.isSuperset(
			Arrays.asList("openid", "profile", "email"),
			Collections.emptyList()));

		assertFalse(Utils.isSuperset(
			Arrays.asList("openid", "profile", "email"),
			Arrays.asList("openid", "address")));
	}


	@Test(expected = NullPointerException.class)
	public void testIsSuperset_nullFirst() {
		Utils.isSuperset(null, Collections.emptyList());
	}


	@Test(expected = NullPointerException.class)
	public void testIsSuperset_nullSecond() {
		Utils.isSuperset(Collections.emptyList(), null);
	}
}
