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
import net.minidev.json.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


public class ValueOperatorTest extends TestCase {
	
	
	public void testOperationName() {
		
		ValueOperator value = new ValueOperator();
		assertEquals(new OperatorName("value"), value.getOperatorName());
	}
	
	
	public void testNullConfig()
		throws PolicyViolationException {

		ValueOperator value = new ValueOperator();
		value.configure(null);
		assertNull(value.getConfiguredValue());

		assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
		assertNull(value.toJSONObjectEntry().getValue());

		// No metadata parameter
		assertNull(value.apply(null));

		// Boolean metadata parameter
		assertNull(value.apply(true));
		assertNull(value.apply(false));

		// String metadata parameter
		assertNull(value.apply("RS256"));

		// String array metadata parameter
		assertNull(value.apply(Arrays.asList("RS256", "ES256")));

		// JSON object metadata parameter
		JSONObject jsonObject = new JSONObject();
		jsonObject.put("x_param", "123");
		assertNull(value.apply(jsonObject));
	}


	public void testBooleanMetadataParameter()
		throws PolicyViolationException {

		for (boolean config: Arrays.asList(true, false)) {

			ValueOperator value = new ValueOperator();
			value.configure(config);
			assertEquals(config, value.getConfiguredValue());

			assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
			assertEquals(config, value.toJSONObjectEntry().getValue());

			assertEquals(config, value.apply(null));
			assertEquals(config, value.apply(true));
			assertEquals(config, value.apply(false));
		}
	}
	

	public void testNumberMetadataParameter()
		throws PolicyViolationException {
		
		ValueOperator value = new ValueOperator();
		int config = 200;
		value.configure(config);
		assertEquals(config, value.getConfiguredValue());
		
		assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
		assertEquals(config, value.toJSONObjectEntry().getValue());
		
		assertEquals(config, value.apply(null));
		assertEquals(config, value.apply("abc"));
	}
	

	public void testStringMetadataParameter()
		throws PolicyViolationException {
		
		ValueOperator value = new ValueOperator();
		String config = "support@federation.example.com";
		value.configure(config);
		assertEquals(config, value.getConfiguredValue());
		
		assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
		assertEquals("support@federation.example.com", value.toJSONObjectEntry().getValue());
		
		assertEquals(config, value.apply(null));
		assertEquals(config, value.apply("abc"));
	}
	

	public void testStringArrayMetadataParameterParam()
		throws PolicyViolationException {
		
		ValueOperator value = new ValueOperator();
		List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
		value.configure(config);
		assertEquals(config, value.getConfiguredValue());
		
		assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
		assertEquals(config, value.toJSONObjectEntry().getValue());
		
		assertEquals(config, value.apply(null));
		assertEquals(config, value.apply(Collections.singletonList("abc")));
	}
	
	
	public void testJSONObjectMetadataParameter()
		throws PolicyViolationException {
		
		ValueOperator value = new ValueOperator();
		JSONObject config = new JSONObject();
		config.put("x_param", "123");
		value.configure(config);
		assertEquals(config, value.getConfiguredValue());
		
		assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
		assertEquals(config, value.toJSONObjectEntry().getValue());
		
		assertEquals(config, value.apply(null));
		assertEquals(config, value.apply(Collections.singletonList("abc")));
	}
	
	
	public void testOperatorNotConfigured()
		throws PolicyViolationException {
		
		try {
			new ValueOperator().apply(null);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}

		try {
			new ValueOperator().apply("RS256");
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}
	}
	
	
	public void testParseNullConfig()
		throws ParseException {
		
		ValueOperator value = new ValueOperator();
		value.parseConfiguration(null);
		assertNull(value.getConfiguredValue());
	}


	public void testParseBooleanConfig()
		throws ParseException {

		ValueOperator value = new ValueOperator();
		value.parseConfiguration(true);
		assertEquals(true, value.getConfiguredValue());
	}
	
	
	public void testParseStringConfig()
		throws ParseException {
		
		ValueOperator value = new ValueOperator();
		String config = "support@federation.example.com";
		value.parseConfiguration(config);
		assertEquals(config, value.getConfiguredValue());
	}
	
	
	public void testParseStringListConfig()
		throws ParseException {
		
		ValueOperator value = new ValueOperator();
		List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
		value.parseConfiguration(config);
		assertEquals(config, value.getConfiguredValue());
	}
	
	
	public void testParseJSONObjectConfig()
		throws ParseException {

		ValueOperator value = new ValueOperator();
		JSONObject config = new JSONObject();
		config.put("x_param", "123");
		value.parseConfiguration(config);
		assertEquals(config, value.getConfiguredValue());
	}
	
	
	public void testMerge_boolean()
		throws PolicyViolationException {
	
		ValueOperator o1 = new ValueOperator();
		o1.configure(true);
		
		ValueOperator o2 = new ValueOperator();
		o2.configure(true);

		ValueOperator merged = (ValueOperator) o1.mergeSubordinate(o2);
		
		assertTrue((Boolean) merged.getConfiguredValue());
		
		ValueOperator o3 = new ValueOperator();
		o3.configure(false);
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value mismatch", e.getMessage());
		}
	}


	public void testCombinationIsAllowed()
		throws PolicyViolationException {

		ValueOperator value = new ValueOperator();
		value.configure("RS256");

		try {
			AddOperator add = new AddOperator();
			add.configure(Collections.singletonList("ES256"));
			value.ensureCombinationIsAllowed(add);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with add is not allowed", e.getMessage());
		}

		try {
			DefaultOperator defaultOp = new DefaultOperator();
			defaultOp.configure("ES256");
			value.ensureCombinationIsAllowed(defaultOp);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with default is not allowed", e.getMessage());
		}

		EssentialOperator essential = new EssentialOperator();
		essential.configure(true);
		value.ensureCombinationIsAllowed(essential);

		essential = new EssentialOperator();
		essential.configure(false);
		value.ensureCombinationIsAllowed(essential);

		try {
			OneOfOperator oneOf = new OneOfOperator();
			oneOf.configure(Arrays.asList("RS256", "ES256"));
			value.ensureCombinationIsAllowed(oneOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with one_of is not allowed", e.getMessage());
		}

		try {
			SubsetOfOperator subsetOf = new SubsetOfOperator();
			subsetOf.configure(Arrays.asList("RS256", "ES256"));
			value.ensureCombinationIsAllowed(subsetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with subset_of is not allowed", e.getMessage());
		}

		try {
			SupersetOfOperator supersetOf = new SupersetOfOperator();
			supersetOf.configure(Arrays.asList("RS256", "ES256"));
			value.ensureCombinationIsAllowed(supersetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with superset_of is not allowed", e.getMessage());
		}
        }
	
	
	public void testMerge_number()
		throws PolicyViolationException {
	
		ValueOperator o1 = new ValueOperator();
		o1.configure(400);
		assertEquals(400, o1.getConfiguredValue());
		
		ValueOperator o2 = new ValueOperator();
		o2.configure(400);
		assertEquals(400, o2.getConfiguredValue());
		
		assertEquals(o1.getConfiguredValue(), o2.getConfiguredValue());
		
		ValueOperator merged = (ValueOperator) o1.mergeSubordinate(o2);
		
		assertEquals(400, merged.getConfiguredValue());
		
		ValueOperator o3 = new ValueOperator();
		o3.configure(100);
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value mismatch", e.getMessage());
		}
	}
	
	
	public void testMerge_string()
		throws PolicyViolationException {
	
		ValueOperator o1 = new ValueOperator();
		o1.configure("a");
		
		ValueOperator o2 = new ValueOperator();
		o2.configure("a");

		ValueOperator merged = (ValueOperator) o1.mergeSubordinate(o2);

		assertEquals("a", merged.getConfiguredValue());
		
		ValueOperator o3 = new ValueOperator();
		o3.configure("b");
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value mismatch", e.getMessage());
		}
	}
	
	
	public void testMerge_stringList()
		throws PolicyViolationException {
	
		ValueOperator o1 = new ValueOperator();
		o1.configure(Arrays.asList("a", "b"));
		
		ValueOperator o2 = new ValueOperator();
		o2.configure(Arrays.asList("a", "b"));

		ValueOperator merged = (ValueOperator) o1.mergeSubordinate(o2);

		assertEquals(Arrays.asList("a", "b"), merged.getConfiguredValue());
		
		ValueOperator o3 = new ValueOperator();
		o3.configure(Arrays.asList("c", "d"));
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value mismatch", e.getMessage());
		}
	}
	
	
	public void testMerge_jsonObject()
		throws PolicyViolationException {
		
		JSONObject jsonObject_1 = new JSONObject();
		jsonObject_1.put("key-1", "value-1");
		
		JSONObject jsonObject_2 = new JSONObject();
		jsonObject_2.put("key-2", "value-2");
		
		ValueOperator o1 = new ValueOperator();
		o1.configure(jsonObject_1);
		
		ValueOperator o2 = new ValueOperator();
		o2.configure(jsonObject_1);

		ValueOperator merged = (ValueOperator) o1.mergeSubordinate(o2);

		assertEquals(jsonObject_1, merged.getConfiguredValue());
		
		ValueOperator o3 = new ValueOperator();
		o3.configure(jsonObject_2);
		
		try {
			o1.mergeSubordinate(o3);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value mismatch", e.getMessage());
		}
	}
}
