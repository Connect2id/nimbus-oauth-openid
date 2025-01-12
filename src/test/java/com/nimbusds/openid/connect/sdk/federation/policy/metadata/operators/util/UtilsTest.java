/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2023, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util;


import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.AddOperator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.DefaultOperator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.SubsetOfOperator;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;


public class UtilsTest extends TestCase {
	
	
	public void testGetOperatorByType_null() {
		
		assertNull(Utils.getOperatorByType(null, SubsetOfOperator.class));
	}
	
	
	public void testGetOperatorByType_one() {
		
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));
		
		assertEquals(subsetOf, Utils.getOperatorByType(Collections.singletonList((Operator) subsetOf), SubsetOfOperator.class));
	}
	
	
	public void testGetOperatorByType_noneFound() {
		
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));
		
		assertNull(Utils.getOperatorByType(Collections.singletonList((Operator) subsetOf), DefaultOperator.class));
	}


	public void testGetOperatorByType_2args_foundFirst() throws PolicyViolationException {

		AddOperator add = AddOperator.create(Arrays.asList("A", "B"));
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("A", "B"));

		assertEquals(add, Utils.getOperatorByType(add, subsetOf, AddOperator.class));
	}


	public void testGetOperatorByType_2args_foundSecond() throws PolicyViolationException {

		AddOperator add = AddOperator.create(Arrays.asList("A", "B"));
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("A", "B"));

		assertEquals(subsetOf, Utils.getOperatorByType(add, subsetOf, SubsetOfOperator.class));
	}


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


	public void testIsSubset_true() {

		Collection<?> c1 = Arrays.asList("A", "B");
		Collection<?> c2 = Arrays.asList("A", "B", "C");

		assertTrue(Utils.isSubset(c1, c2));
		assertTrue(Utils.isSubset((Object) c1, c2));
		assertTrue(Utils.isSubset(c1, (Object) c2));
	}


	public void testIsSubset_false() {

		Collection<?> c1 = Arrays.asList("A", "B");
		Collection<?> c2 = Arrays.asList("B", "C");

		assertFalse(Utils.isSubset(c1, c2));
		assertFalse(Utils.isSubset((Object) c1, c2));
		assertFalse(Utils.isSubset(c1, (Object) c2));
	}


	public void testIsSuperset_true() {

		Collection<?> c1 = Arrays.asList("A", "B", "C");
		Collection<?> c2 = Arrays.asList("A", "B");

		assertTrue(Utils.isSuperset(c1, c2));
		assertTrue(Utils.isSuperset((Object) c1, c2));
	}


	public void testIsSuperset_false() {

		Collection<?> c1 = Arrays.asList("A", "B");
		Collection<?> c2 = Arrays.asList("B", "C");

		assertFalse(Utils.isSuperset(c1, c2));
		assertFalse(Utils.isSuperset((Object) c1, c2));
	}
}
