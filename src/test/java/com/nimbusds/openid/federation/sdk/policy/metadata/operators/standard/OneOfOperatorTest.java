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
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.OneOfOperator;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


public class OneOfOperatorTest extends TestCase {


	public void testActionType() {

		assertEquals(Collections.singleton(ActionType.CHECK), new OneOfOperator().getActionTypes());
	}
	
	
	public void testOneOf_string()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("ES256", "ES384", "ES512");
		
		OneOfOperator oneOf = new OneOfOperator();
		assertEquals(new OperatorName("one_of"), oneOf.getOperatorName());
		oneOf.configure(config);
		assertEquals(config, oneOf.getConfiguredJSONArray());

		// no parameter
		assertNull(oneOf.apply(null));

		// parameter present
		assertEquals("ES384", oneOf.apply("ES384"));

		// fail
		try {
			oneOf.apply("PS256");
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed one_of check", e.getMessage());
		}
	}


	public void testOneOf_number()
		throws PolicyViolationException {

		List<Integer> config = Arrays.asList(1, 2, 3);

		OneOfOperator oneOf = OneOfOperator.create(config);
		assertEquals(config, oneOf.getConfiguredJSONArray());

		// no parameter
		assertNull(oneOf.apply(null));

		// parameter present
		assertEquals(1, oneOf.apply(1));
		assertEquals(2, oneOf.apply(2));
		assertEquals(3, oneOf.apply(3));

		// fail
		try {
			oneOf.apply(4);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed one_of check", e.getMessage());
		}
	}


	public void testOneOf_jsonObject()
		throws PolicyViolationException {

		JSONObject o1 = new JSONObject();
		o1.put("one", 1);

		JSONObject o2 = new JSONObject();
		o2.put("two", 2);

		JSONObject o3 = new JSONObject();
		o3.put("three", 3);

		List<JSONObject> config = Arrays.asList(o1, o2, o3);

		OneOfOperator oneOf = OneOfOperator.create(config);
		assertEquals(config, oneOf.getConfiguredJSONArray());

		// no parameter
		assertNull(oneOf.apply(null));

		// parameter present
		assertEquals(o1, oneOf.apply(o1));
		assertEquals(o2, oneOf.apply(o2));
		assertEquals(o3, oneOf.apply(o3));

		// fail
		JSONObject o4 = new JSONObject();
		o3.put("four", 4);

		try {
			oneOf.apply(o4);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed one_of check", e.getMessage());
		}
	}


	public void testOneOfEmptyConfiguration() {

		List<String> config = Collections.emptyList();

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(config);
		assertEquals(config, oneOf.getConfiguredJSONArray());

		try {
			oneOf.apply("PS256");
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed one_of check", e.getMessage());
		}
	}


	public void testOneOf_stringArrayConfig_booleanMetadataParameter() {

		try {
			OneOfOperator.create(Arrays.asList("ES256", "ES384", "ES512")).apply(true);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed one_of check", e.getMessage());
		}
	}


	public void testOneOf_stringArrayConfig_numberMetadataParameter() {

		try {
			OneOfOperator.create(Arrays.asList("ES256", "ES384", "ES512")).apply(3.14);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed one_of check", e.getMessage());
		}
	}
	
	
	public void testNotConfigured()
		throws PolicyViolationException {
		
		try {
			new OneOfOperator().apply(null);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}
	}
	
	
	public void testParseConfiguration()
		throws ParseException, PolicyViolationException {

		List<?> stringArray = Arrays.asList("ES256", "ES384", "ES512");
		List<?> numberArray = Arrays.asList(1,2,3.14);
		List<?> booleanArray = Arrays.asList(true, false);

		JSONObject o1 = new JSONObject();
		o1.put("one", 1);

		JSONObject o2 = new JSONObject();
		o2.put("two", 2);

		JSONObject o3 = new JSONObject();
		o3.put("three", 3);

		List<?> objectArray = Arrays.asList(o1, o2, o3);

		List<List<?>> candidates = Arrays.asList(stringArray, numberArray, booleanArray, objectArray);

		for (List<?> config: candidates) {
			OneOfOperator oneOf = new OneOfOperator();
			oneOf.parseConfiguration(config);
			assertEquals(config, oneOf.getConfiguredJSONArray());

			assertEquals(oneOf.getOperatorName().getValue(), oneOf.toJSONObjectEntry().getKey());
			assertEquals(config, oneOf.toJSONObjectEntry().getValue());

			assertEquals(config.get(0), oneOf.apply(config.get(0)));
		}
	}
	
	
	public void testMerge() throws PolicyViolationException {
		
		List<String> config_1 = Arrays.asList("ES256", "ES384", "ES512");
		List<String> config_2 = Arrays.asList("ES256", "ES384", "ES512", "PS256", "PS384", "PS512");
		
		OneOfOperator o1 = new OneOfOperator();
		o1.configure(config_1);
		OneOfOperator o2 = new OneOfOperator();
		o2.configure(config_2);

		OneOfOperator merged = (OneOfOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("ES256", "ES384", "ES512"), merged.getConfiguredJSONArray());
	}
	
	
	public void testMerge_noIntersection() {
		
		List<String> config_1 = Arrays.asList("ES256", "ES384", "ES512");
		List<String> config_2 = Arrays.asList("PS256", "PS384", "PS512");
		
		OneOfOperator o1 = new OneOfOperator();
		o1.configure(config_1);
		OneOfOperator o2 = new OneOfOperator();
		o2.configure(config_2);

		try {
			o1.mergeSubordinate(o2);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate one_of operator merge resulted in empty intersection", e.getMessage());
		}
	}
}
