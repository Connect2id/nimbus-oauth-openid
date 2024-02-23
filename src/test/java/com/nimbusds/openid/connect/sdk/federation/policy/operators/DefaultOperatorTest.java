/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.policy.operators;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.policy.framework.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.framework.PolicyViolationException;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


public class DefaultOperatorTest extends TestCase {
	
	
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


	public void testCombinationIsAllowed_string()
		throws PolicyViolationException {

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure("RS256");

		try {
			ValueOperator value = new ValueOperator();
			value.configure("RS256");
			defaultOp.ensureCombinationIsAllowed(value);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with value is not allowed", e.getMessage());
		}

		AddOperator add = new AddOperator();
		add.configure(Collections.singletonList("ES256"));
		defaultOp.ensureCombinationIsAllowed(add);

		add = new AddOperator();
		add.configure(Collections.singletonList("RS256"));
		defaultOp.ensureCombinationIsAllowed(add);

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("RS256", "ES256"));
		defaultOp.ensureCombinationIsAllowed(oneOf);

		oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("PS256", "PS384", "PS512"));
		try {
			defaultOp.ensureCombinationIsAllowed(oneOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with one_of is not allowed: The value of default MUST be among the one_of values", e.getMessage());
		}

		try {
			SubsetOfOperator subsetOf = new SubsetOfOperator();
			subsetOf.configure(Collections.singletonList("RS256"));
			defaultOp.ensureCombinationIsAllowed(subsetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The configured operator value is not an array", e.getMessage());
		}

		try {
			SupersetOfOperator supersetOf = new SupersetOfOperator();
			supersetOf.configure(Collections.singletonList("RS256"));
			defaultOp.ensureCombinationIsAllowed(supersetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The configured operator value is not an array", e.getMessage());
		}
	}


	public void testCombinationIsAllowed_stringArray()
		throws PolicyViolationException {

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure(Arrays.asList("RS256", "ES256"));

		try {
			ValueOperator value = new ValueOperator();
			value.configure(Arrays.asList("RS256", "ES256"));
			defaultOp.ensureCombinationIsAllowed(value);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with value is not allowed", e.getMessage());
		}

		AddOperator add = new AddOperator();
		add.configure(Collections.singletonList("ES256"));
		defaultOp.ensureCombinationIsAllowed(add);

		add = new AddOperator();
		add.configure(Collections.singletonList("RS256"));
		defaultOp.ensureCombinationIsAllowed(add);

		add = new AddOperator();
		add.configure(Collections.singletonList("PS256"));
		defaultOp.ensureCombinationIsAllowed(add);

		EssentialOperator essential = new EssentialOperator();
		essential.configure(true);
		defaultOp.ensureCombinationIsAllowed(essential);

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("RS256", "ES256"));
		try {
			defaultOp.ensureCombinationIsAllowed(oneOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with one_of is not allowed: The value of default MUST be among the one_of values", e.getMessage());
		}

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("RS256", "ES256", "PS256"));
		defaultOp.ensureCombinationIsAllowed(subsetOf);

		subsetOf = new SubsetOfOperator();
		subsetOf.configure(Collections.singletonList("RS256"));
		try {
			defaultOp.ensureCombinationIsAllowed(subsetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with subset_of is not allowed: The values of default MUST be subset of the values of subset_of", e.getMessage());
		}

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("RS256"));
		defaultOp.ensureCombinationIsAllowed(supersetOf);

		supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("PS256"));
		try {
			defaultOp.ensureCombinationIsAllowed(supersetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with superset_of is not allowed: The values of default MUST be a superset of the values of superset_of", e.getMessage());
		}
	}
	
	
	public void testMerge_boolean() throws PolicyViolationException {
		
		DefaultOperator o1 = new DefaultOperator();
		o1.configure(true);
		
		DefaultOperator o2 = new DefaultOperator();
		o2.configure(true);

		DefaultOperator merged = (DefaultOperator) o1.mergeSubordinate(o2);
		
		assertEquals(true, merged.getConfiguredValue());
		
		DefaultOperator o3 = new DefaultOperator();
		o3.configure(false);
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate default operator does not match", e.getMessage());
		}
	}
	
	
	public void testMerge_string() throws PolicyViolationException {
		
		DefaultOperator o1 = new DefaultOperator();
		o1.configure("a");
		
		DefaultOperator o2 = new DefaultOperator();
		o2.configure("a");

		DefaultOperator merged = (DefaultOperator) o1.mergeSubordinate(o2);

		assertEquals("a", merged.getConfiguredValue());
		
		DefaultOperator o3 = new DefaultOperator();
		o3.configure("b");
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate default operator does not match", e.getMessage());
		}
	}
	
	
	public void testMerge_stringList() throws PolicyViolationException {
		
		DefaultOperator o1 = new DefaultOperator();
		o1.configure(Arrays.asList("a", "b"));
		
		DefaultOperator o2 = new DefaultOperator();
		o2.configure(Arrays.asList("a", "b"));

		DefaultOperator merged = (DefaultOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("a", "b"), merged.getConfiguredValue());
		
		DefaultOperator o3 = new DefaultOperator();
		o3.configure(Arrays.asList("c", "d"));
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate default operator does not match", e.getMessage());
		}
	}
}
