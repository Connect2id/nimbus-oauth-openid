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
import net.minidev.json.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;


public class SubsetOfOperatorTest extends TestCase {


	public void testActionType() {

		assertEquals(new HashSet<>(Arrays.asList(ActionType.CHECK, ActionType.MODIFIER)), new SubsetOfOperator().getActionTypes());
	}
	
	
	public void testSubset_noMetadataParameter()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());
		
		assertNull(subsetOf.apply(null));
	}


	public void testSubset_1()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());

		List<String> param = Arrays.asList("code", "code id_token token", "code id_token");

		assertEquals(Arrays.asList("code", "code id_token"), subsetOf.apply(param));
	}


	public void testSubset_2()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());

		List<String> param = Collections.singletonList("code");

		assertEquals(Collections.singletonList("code"), subsetOf.apply(param));
	}


	public void testSubset_3()
		throws PolicyViolationException {

		List<String> config = Collections.singletonList("code");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());

		List<String> param = Arrays.asList("code", "code id_token token", "code id_token");

		assertEquals(Collections.singletonList("code"), subsetOf.apply(param));
	}


	public void testSubset_4()
		throws PolicyViolationException {

		List<Number> config = Collections.singletonList((Number) 1);

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());

		List<Number> param = Arrays.asList((Number) 1, 2, 3);

		assertEquals(Collections.singletonList((Number) 1), subsetOf.apply(param));
	}
	
	
	public void testSubset_emptyIntersection()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());

		List<String> param = Collections.singletonList("id_token");

		assertNull(subsetOf.apply(param));
	}


	public void testSubset_parameterEqualsConfig()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());

		List<String> param = config;

		assertEquals(config, subsetOf.apply(param));
	}


	public void testSubset_unsupportedType_boolean() {

		try {
			SubsetOfOperator.create(Arrays.asList("code", "code token", "code id_token"))
				.apply(true);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported type", e.getMessage());
		}
	}


	public void testSubset_unsupportedType_number() {

		try {
			SubsetOfOperator.create(Arrays.asList("code", "code token", "code id_token"))
				.apply(3.14);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported type", e.getMessage());
		}
	}


	public void testEmptyConfiguration()
		throws PolicyViolationException {

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Collections.<String>emptyList());
		assertTrue(subsetOf.getConfiguredJSONArray().isEmpty());

		assertNull(subsetOf.apply(Arrays.asList("code", "id_token")));
	}
	
	
	public void testSubset_emptyParameter()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());
		
		assertNull(subsetOf.apply(Collections.<String>emptyList()));
	}
	
	
	public void testSubset_noParameter()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());
		
		assertNull(subsetOf.apply(null));
	}
	
	
	public void testNotConfigured()
		throws PolicyViolationException {
		
		try {
			new SubsetOfOperator().apply(null);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}
	}
	
	
	public void testParseConfiguration_stringArray()
		throws ParseException, PolicyViolationException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.parseConfiguration(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());
		
		assertEquals(subsetOf.getOperatorName().getValue(), subsetOf.toJSONObjectEntry().getKey());
		assertEquals(config, subsetOf.toJSONObjectEntry().getValue());

		assertEquals(Arrays.asList("code", "code id_token"), subsetOf.apply(Arrays.asList("code", "code id_token", "id_token")));
	}


	public void testParseConfiguration_objectArray()
		throws ParseException, PolicyViolationException {

		JSONObject o1 = new JSONObject();
		o1.put("one", 1);

		JSONObject o2 = new JSONObject();
		o2.put("two", 2);

		JSONObject o3 = new JSONObject();
		o3.put("three", 3);

		JSONObject o4 = new JSONObject();
		o3.put("four", 4);

		List<?> config = Arrays.asList(o1, o2, o3);

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.parseConfiguration(config);
		assertEquals(config, subsetOf.getConfiguredJSONArray());

		assertEquals(subsetOf.getOperatorName().getValue(), subsetOf.toJSONObjectEntry().getKey());
		assertEquals(config, subsetOf.toJSONObjectEntry().getValue());

		assertEquals(Arrays.asList(o1, o2), subsetOf.apply(Arrays.asList(o1, o2, o4)));
	}


	public void testEnsureCombinationIsAllowed()
		throws PolicyViolationException {

		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("RS256", "ES256"));

		try {
			subsetOf.ensureCombinationIsAllowed(ValueOperator.create(Arrays.asList("RS256", "ES256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with value is not allowed", e.getMessage());
		}

		subsetOf.ensureCombinationIsAllowed(AddOperator.create(Arrays.asList("RS256", "ES256")));
		subsetOf.ensureCombinationIsAllowed(AddOperator.create(Collections.singletonList("RS256")));

		try {
			subsetOf.ensureCombinationIsAllowed(AddOperator.create(Arrays.asList("RS256", "PS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with add is not allowed: The values of add MUST be a subset of the values of subset_of", e.getMessage());
		}

		subsetOf.ensureCombinationIsAllowed(DefaultOperator.create(Arrays.asList("RS256", "ES256")));
		subsetOf.ensureCombinationIsAllowed(DefaultOperator.create(Collections.singletonList("RS256")));

		try {
			subsetOf.ensureCombinationIsAllowed(DefaultOperator.create(Arrays.asList("RS256", "PS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with default is not allowed: The values of default MUST be subset of the values of subset_of", e.getMessage());
		}

		subsetOf.ensureCombinationIsAllowed(EssentialOperator.create(true));
		subsetOf.ensureCombinationIsAllowed(EssentialOperator.create(false));

		try {
			subsetOf.ensureCombinationIsAllowed(OneOfOperator.create(Arrays.asList("RS256", "ES256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with one_of is not allowed", e.getMessage());
		}

		subsetOf.ensureCombinationIsAllowed(SupersetOfOperator.create(Arrays.asList("RS256", "ES256")));
		subsetOf.ensureCombinationIsAllowed(SupersetOfOperator.create(Collections.singletonList("RS256")));
		subsetOf.ensureCombinationIsAllowed(SupersetOfOperator.create(Collections.singletonList("ES256")));

		try {
			subsetOf.ensureCombinationIsAllowed(SupersetOfOperator.create(Collections.singletonList("PS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with superset_of is not allowed: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}

		try {
			subsetOf.ensureCombinationIsAllowed(SupersetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with superset_of is not allowed: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}
	}
	
	
	public void testMerge()
		throws PolicyViolationException {
		
		List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
		List<String> config_2 = Arrays.asList("openid", "eduperson", "address");
		
		SubsetOfOperator o1 = new SubsetOfOperator();
		o1.configure(config_1);
		SubsetOfOperator o2 = new SubsetOfOperator();
		o2.configure(config_2);

		SubsetOfOperator merged = (SubsetOfOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("openid", "eduperson"), merged.getConfiguredJSONArray());
	}
	
	
	public void testMerge_noIntersection() {
		
		List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
		List<String> config_2 = Arrays.asList("email", "address");
		
		SubsetOfOperator o1 = new SubsetOfOperator();
		o1.configure(config_1);
		SubsetOfOperator o2 = new SubsetOfOperator();
		o2.configure(config_2);

		try {
			o1.mergeSubordinate(o2);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate subset_of operator merge resulted in empty intersection", e.getMessage());
		}
	}
}
