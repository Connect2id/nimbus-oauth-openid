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

import static org.junit.Assert.*;


public class UtilsTest {


        @Test
        public void testGetOperatorByType_null() {
		
		assertNull(Utils.getOperatorByType(null, SubsetOfOperator.class));
	}


        @Test
        public void testGetOperatorByType_one() {
		
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));
		
		assertEquals(subsetOf, Utils.getOperatorByType(Collections.singletonList((Operator) subsetOf), SubsetOfOperator.class));
	}


        @Test
        public void testGetOperatorByType_noneFound() {
		
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "email"));
		
		assertNull(Utils.getOperatorByType(Collections.singletonList((Operator) subsetOf), DefaultOperator.class));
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
}
