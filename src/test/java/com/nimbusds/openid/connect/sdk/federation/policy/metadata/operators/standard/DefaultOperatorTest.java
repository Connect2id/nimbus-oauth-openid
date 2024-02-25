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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ActionType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


public class DefaultOperatorTest extends TestCase {


	public void testActionType() {

		assertEquals(Collections.singleton(ActionType.MODIFIER), new DefaultOperator().getActionTypes());
	}
	
	
	public void testBooleanMetadataParameter()
		throws PolicyViolationException {

		for (boolean config: Arrays.asList(true, false)) {

			DefaultOperator defaultOp = new DefaultOperator();
			assertEquals(new OperatorName("default"), defaultOp.getOperatorName());
			defaultOp.configure(config);
			assertEquals(config, defaultOp.getConfiguredValue());

			assertEquals(defaultOp.getOperatorName().getValue(), defaultOp.toJSONObjectEntry().getKey());
			assertEquals(config, defaultOp.toJSONObjectEntry().getValue());

			assertEquals(config, defaultOp.apply(null));
			assertTrue((Boolean) defaultOp.apply(true));
			assertFalse((Boolean) defaultOp.apply(false));
		}
	}
	

	public void testStringMetadataParameter()
		throws PolicyViolationException {
		
		DefaultOperator defaultOp = new DefaultOperator();
		assertEquals(new OperatorName("default"), defaultOp.getOperatorName());
		String config = "support@federation.example.com";
		defaultOp.configure(config);
		assertEquals(config, defaultOp.getConfiguredValue());
		
		assertEquals(defaultOp.getOperatorName().getValue(), defaultOp.toJSONObjectEntry().getKey());
		assertEquals(config, defaultOp.toJSONObjectEntry().getValue());
		
		assertEquals(config, defaultOp.apply(null));
		assertEquals("admin@example.com", defaultOp.apply("admin@example.com"));
	}
	

	public void testStringListMetadataParameter()
		throws PolicyViolationException {
		
		DefaultOperator defaultOp = new DefaultOperator();
		assertEquals(new OperatorName("default"), defaultOp.getOperatorName());
		List<String> stringListParam = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
		defaultOp.configure(stringListParam);
		assertEquals(stringListParam, defaultOp.getConfiguredValue());
		
		assertEquals(defaultOp.getOperatorName().getValue(), defaultOp.toJSONObjectEntry().getKey());
		assertEquals(stringListParam, defaultOp.toJSONObjectEntry().getValue());
		
		assertEquals(stringListParam, defaultOp.apply(null));
		assertEquals(Arrays.asList("support@example.com", "admin@example.com"), defaultOp.apply(Arrays.asList("support@example.com", "admin@example.com")));
	}


	public void testValueMustNotBeNull() {

		try {
			DefaultOperator.create(null);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The default value must not be null", e.getMessage());
		}

		try {
			DefaultOperator defaultOp = new DefaultOperator();
			defaultOp.configure(null);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The default value must not be null", e.getMessage());
		}
	}
	
	
	public void testIllegalState()
		throws PolicyViolationException {
		
		try {
			new DefaultOperator().apply(null);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}
	}
	
	
	public void testParseBooleanConfiguration()
		throws ParseException {
		
		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.parseConfiguration(true);
		assertEquals(true, defaultOp.getConfiguredValue());
	}
	
	
	public void testParseStringConfiguration()
		throws ParseException {
		
		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.parseConfiguration("support@federation.example.com");
		assertEquals("support@federation.example.com", defaultOp.getConfiguredValue());
	}
	
	
	public void testParseStringListConfiguration()
		throws ParseException {
		
		DefaultOperator defaultOp = new DefaultOperator();
		List<String> stringListParam = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
		defaultOp.parseConfiguration(stringListParam);
		assertEquals(stringListParam, defaultOp.getConfiguredValue());
	}


	public void testParseNull() {

		DefaultOperator defaultOp = new DefaultOperator();
		try {
			defaultOp.parseConfiguration(null);
			fail();
		} catch (ParseException e) {
			assertEquals("The default value must not be null", e.getMessage());
		}
	}


	public void testCombinationIsAllowed_string()
		throws PolicyViolationException {

		DefaultOperator defaultOp = DefaultOperator.create("RS256");

		try {
			defaultOp.ensureCombinationIsAllowed(ValueOperator.create("RS256"));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with value is not allowed", e.getMessage());
		}

		defaultOp.ensureCombinationIsAllowed(AddOperator.create(Collections.singletonList("ES256")));
		defaultOp.ensureCombinationIsAllowed(AddOperator.create(Collections.singletonList("RS256")));
		defaultOp.ensureCombinationIsAllowed(OneOfOperator.create(Arrays.asList("RS256", "ES256")));

		try {
			defaultOp.ensureCombinationIsAllowed(OneOfOperator.create(Arrays.asList("PS256", "PS384", "PS512")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with one_of is not allowed: The value of default MUST be among the one_of values", e.getMessage());
		}

		try {
			defaultOp.ensureCombinationIsAllowed(SubsetOfOperator.create(Collections.singletonList("RS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The configured operator value is not an array", e.getMessage());
		}

		try {
			defaultOp.ensureCombinationIsAllowed(SupersetOfOperator.create(Collections.singletonList("RS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The configured operator value is not an array", e.getMessage());
		}
	}


	public void testCombinationIsAllowed_stringArray()
		throws PolicyViolationException {

		DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("RS256", "ES256"));

		try {
			defaultOp.ensureCombinationIsAllowed(ValueOperator.create(Arrays.asList("RS256", "ES256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with value is not allowed", e.getMessage());
		}

		defaultOp.ensureCombinationIsAllowed(AddOperator.create(Collections.singletonList("ES256")));
		defaultOp.ensureCombinationIsAllowed(AddOperator.create(Collections.singletonList("RS256")));
		defaultOp.ensureCombinationIsAllowed(AddOperator.create(Collections.singletonList("PS256")));

		defaultOp.ensureCombinationIsAllowed(EssentialOperator.create(true));
		defaultOp.ensureCombinationIsAllowed(EssentialOperator.create(false));

		try {
			defaultOp.ensureCombinationIsAllowed(OneOfOperator.create(Arrays.asList("RS256", "ES256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with one_of is not allowed: The value of default MUST be among the one_of values", e.getMessage());
		}

		defaultOp.ensureCombinationIsAllowed(SubsetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256")));

		try {
			defaultOp.ensureCombinationIsAllowed(SubsetOfOperator.create(Collections.singletonList("RS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with subset_of is not allowed: The values of default MUST be subset of the values of subset_of", e.getMessage());
		}

		defaultOp.ensureCombinationIsAllowed(SupersetOfOperator.create(Collections.singletonList("RS256")));

		try {
			defaultOp.ensureCombinationIsAllowed(SupersetOfOperator.create(Collections.singletonList("PS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with superset_of is not allowed: The values of default MUST be a superset of the values of superset_of", e.getMessage());
		}
	}
	
	
	public void testMerge_boolean() throws PolicyViolationException {
		
		DefaultOperator merged = (DefaultOperator) DefaultOperator.create(true).mergeSubordinate(DefaultOperator.create(true));
		assertEquals(true, merged.getConfiguredValue());
		
		try {
			DefaultOperator.create(true).mergeSubordinate(DefaultOperator.create(false));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate default operator does not match", e.getMessage());
		}
	}
	
	
	public void testMerge_string() throws PolicyViolationException {
		
		DefaultOperator merged = (DefaultOperator) DefaultOperator.create("a").mergeSubordinate(DefaultOperator.create("a"));
		assertEquals("a", merged.getConfiguredValue());
		
		try {
			DefaultOperator.create("a").mergeSubordinate(DefaultOperator.create("b"));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate default operator does not match", e.getMessage());
		}
	}
	
	
	public void testMerge_stringList() throws PolicyViolationException {
		
		DefaultOperator merged = (DefaultOperator) DefaultOperator.create(Arrays.asList("a", "b"))
			.mergeSubordinate(DefaultOperator.create(Arrays.asList("a", "b")));
		
		assertEquals(Arrays.asList("a", "b"), merged.getConfiguredValue());
		
		try {
			DefaultOperator.create(Arrays.asList("a", "b")).mergeSubordinate(DefaultOperator.create(Arrays.asList("c", "d")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate default operator does not match", e.getMessage());
		}
	}
}
