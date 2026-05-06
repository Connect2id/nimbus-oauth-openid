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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.AddOperator;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


public class AddOperatorTest extends TestCase {


	public void testActionType() {

		assertEquals(Collections.singleton(ActionType.MODIFIER), new AddOperator().getActionTypes());
	}
	

	public void testStringArrayParam()
		throws PolicyViolationException {
		
		AddOperator add = new AddOperator();
		assertEquals(new OperatorName("add"), add.getOperatorName());
		
		List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
		
		add.configure(config);
		
		assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
		assertEquals(config, add.toJSONObjectEntry().getValue());
		
		assertEquals(config, add.apply(null));
		assertEquals(config, add.apply(Collections.<String>emptyList()));
		assertEquals(Arrays.asList("support@example.com", config.get(0), config.get(1)), add.apply(Collections.singletonList("support@example.com")));
		assertEquals(Arrays.asList("admin@example.com", "support@example.com", config.get(0), config.get(1)), add.apply(Arrays.asList("admin@example.com", "support@example.com")));

		// Must not add value already present
		assertEquals(config, add.apply(Collections.singletonList("support@federation.example.com")));
	}


	public void testStringArrayParam_staticCreate()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");

		AddOperator add = AddOperator.create(config);
		assertEquals(new OperatorName("add"), add.getOperatorName());

		assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
		assertEquals(config, add.toJSONObjectEntry().getValue());

		assertEquals(config, add.apply(null));
		assertEquals(config, add.apply(Collections.<String>emptyList()));
		assertEquals(Arrays.asList("support@example.com", config.get(0), config.get(1)), add.apply(Collections.singletonList("support@example.com")));
		assertEquals(Arrays.asList("admin@example.com", "support@example.com", config.get(0), config.get(1)), add.apply(Arrays.asList("admin@example.com", "support@example.com")));

		// Must not add value already present
		assertEquals(config, add.apply(Collections.singletonList("support@federation.example.com")));
	}


	public void testNumberArrayParam_staticCreate()
		throws PolicyViolationException {

		List<Number> config = Arrays.asList((Number) 2, 3);

		AddOperator add = AddOperator.create(config);
		assertEquals(new OperatorName("add"), add.getOperatorName());

		assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
		assertEquals(config, add.toJSONObjectEntry().getValue());

		assertEquals(config, add.apply(null));
		assertEquals(config, add.apply(Collections.<String>emptyList()));
		assertEquals(Arrays.asList((Number)1, config.get(0), config.get(1)), add.apply(Collections.singletonList(1)));
		assertEquals(Arrays.asList((Number)0, 1, config.get(0), config.get(1)), add.apply(Arrays.asList(0, 1)));
	}


	public void testJSONObjectArrayParam_staticCreate()
		throws PolicyViolationException {

		JSONObject o1 = new JSONObject();
		o1.put("one", 1);

		JSONObject o2 = new JSONObject();
		o2.put("two", 2);

		List<JSONObject> config = Arrays.asList(o1, o2);

		AddOperator add = AddOperator.create(config);
		assertEquals(new OperatorName("add"), add.getOperatorName());

		assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
		assertEquals(config, add.toJSONObjectEntry().getValue());

		assertEquals(config, add.apply(null));
		assertEquals(config, add.apply(Collections.<String>emptyList()));

		JSONObject o3 = new JSONObject();
		o3.put("three", 3);

		assertEquals(Arrays.asList((JSONObject)o1, o2), add.apply(Collections.singletonList(o1)));
		assertEquals(Arrays.asList((JSONObject)o1, o3, o2), add.apply(Arrays.asList(o1, o3)));
	}


	public void testResultImmutable()
		throws PolicyViolationException {

		List<String> result = (List<String>)AddOperator.create(Collections.singletonList("c")).apply(Arrays.asList("a", "b"));

		try {
			result.add("d");
			fail();
		} catch (UnsupportedOperationException e) {
			assertNull(e.getMessage());
		}
	}
	
	
	public void testIllegalState()
		throws PolicyViolationException {
		
		try {
			new AddOperator().apply(Collections.singletonList("a"));
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}

		try {
			new AddOperator().apply(null);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}
	}
	
	
	public void testParseConfig_string() {
		
		try {
			new AddOperator().parseConfiguration("support@federation.example.com");
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal add operator configuration", e.getMessage());
		}
	}
	
	
	public void testParseConfig_stringArray()
		throws ParseException {
		
		AddOperator add = new AddOperator();
		add.parseConfiguration(JSONArrayUtils.parse("[\"support@federation.example.com\",\"admin@federation.example.com\"]"));
		assertEquals(Arrays.asList("support@federation.example.com", "admin@federation.example.com"), add.getConfiguredJSONArray());
	}


	public void testParseConfig_numberArray()
		throws ParseException {

		AddOperator add = new AddOperator();
		add.parseConfiguration(JSONArrayUtils.parse("[1,2,3]"));
		assertEquals(Arrays.asList(1L, 2L, 3L), add.getConfiguredJSONArray());
	}
	
	
	public void testParseConfig_mixedArray()
		throws ParseException {

		AddOperator add = new AddOperator();
		add.parseConfiguration(JSONArrayUtils.parse("[\"support@federation.example.com\", 1]"));
		assertEquals(Arrays.asList("support@federation.example.com", 1L), add.getConfiguredJSONArray());
	}
	
	
	public void testMerge_singletonStringArray_singletonStringArray()
		throws PolicyViolationException {
		
		AddOperator o1 = AddOperator.create(Collections.singletonList("a"));
		
		AddOperator o2 = AddOperator.create(Collections.singletonList("b"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("a", "b"), merged.getConfiguredJSONArray());
	}
	
	
	public void testMerge_singletonStringArray_stringArray() throws PolicyViolationException {
		
		AddOperator o1 = AddOperator.create(Collections.singletonList("a"));
		
		AddOperator o2 = AddOperator.create(Arrays.asList("b", "c"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("a", "b", "c"), merged.getConfiguredJSONArray());
	}
	
	
	public void testMerge_stringArray_stringArray() throws PolicyViolationException {
		
		AddOperator o1 = AddOperator.create(Arrays.asList("a", "b"));
		
		AddOperator o2 = AddOperator.create(Arrays.asList("c", "d"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("a", "b", "c", "d"), merged.getConfiguredJSONArray());
	}


	public void testMerge_stringArray_stringArray_noDuplicates() throws PolicyViolationException {

		AddOperator o1 = AddOperator.create(Arrays.asList("a", "b"));

		AddOperator o2 = AddOperator.create(Arrays.asList("b", "c"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);

		assertEquals(Arrays.asList("a", "b", "c"), merged.getConfiguredJSONArray());
	}
}
