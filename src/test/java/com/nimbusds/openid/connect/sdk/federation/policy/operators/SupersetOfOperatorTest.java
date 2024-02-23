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


public class SupersetOfOperatorTest extends TestCase {
	
	
	public void testSupersetOf() throws PolicyViolationException {
		
		List<String> config = Arrays.asList("ES256", "RS256");
		
		SupersetOfOperator supersetOf = new SupersetOfOperator();
		assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
		supersetOf.configure(config);
		assertEquals(config, supersetOf.getConfiguredStringList());
		
		List<String> param = Arrays.asList("ES256", "ES384", "RS256", "RS512");
		
		assertEquals(param, supersetOf.apply(param));
	}


	public void testSupersetOf_singleton_1() throws PolicyViolationException {

		List<String> config = Collections.singletonList("ES256");

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
		supersetOf.configure(config);
		assertEquals(config, supersetOf.getConfiguredStringList());

		List<String> param = Collections.singletonList("ES256");

		assertEquals(param, supersetOf.apply(param));
	}


	public void testSupersetOf_singleton_2() throws PolicyViolationException {

		List<String> config = Collections.singletonList("ES256");

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
		supersetOf.configure(config);
		assertEquals(config, supersetOf.getConfiguredStringList());

		List<String> param = Arrays.asList("ES256", "ES384", "ES512");

		assertEquals(param, supersetOf.apply(param));
	}


	public void testSupersetOf_emptyMetadataParameter() {

		List<String> config = Arrays.asList("ES256", "RS256");

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
		supersetOf.configure(config);
		assertEquals(config, supersetOf.getConfiguredStringList());

		try {
			supersetOf.apply(Collections.<String>emptyList());
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Missing superset_of values: [ES256, RS256]", e.getMessage());
		}
	}

	public void testSupersetOf_missingValue() {

		List<String> config = Arrays.asList("ES256", "RS256");

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
		supersetOf.configure(config);
		assertEquals(config, supersetOf.getConfiguredStringList());

		List<String> param = Collections.singletonList("ES256");

		try {
			assertEquals(param, supersetOf.apply(param));
		} catch (PolicyViolationException e) {
			assertEquals("Missing superset_of values: [RS256]", e.getMessage());
		}
	}


	public void testSupersetOf_missingTwoValues() {

		List<String> config = Arrays.asList("ES256", "RS256");

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
		supersetOf.configure(config);
		assertEquals(config, supersetOf.getConfiguredStringList());

		List<String> param = Collections.singletonList("PS256");

		try {
			assertEquals(param, supersetOf.apply(param));
		} catch (PolicyViolationException e) {
			assertEquals("Missing superset_of values: [ES256, RS256]", e.getMessage());
		}
	}

	
	public void testSupersetOf_noMetadataParameter()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("ES256", "RS256");
		
		SupersetOfOperator supersetOf = new SupersetOfOperator();
		assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
		supersetOf.configure(config);
		assertEquals(config, supersetOf.getConfiguredStringList());

		assertNull(supersetOf.apply(null));
	}


	public void testSupersetOf_unsupportedType_boolean() {

		List<String> config = Arrays.asList("ES256", "RS256");

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.configure(config);

		try {
			assertNull(supersetOf.apply(true));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported type", e.getMessage());
		}
	}


	public void testSupersetOf_unsupportedType_number() {

		List<String> config = Arrays.asList("ES256", "RS256");

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.configure(config);

		try {
			assertNull(supersetOf.apply(3.14));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported type", e.getMessage());
		}
	}
	
	
	public void testNotConfigured()
		throws PolicyViolationException{
		
		try {
			new SupersetOfOperator().apply(null);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("The operator must be configured", e.getMessage());
		}
	}
	
	
	public void testParseConfiguration()
		throws ParseException {
		
		List<String> config = Arrays.asList("ES256", "RS256");
		
		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.parseConfiguration(config);
		assertEquals(config, supersetOf.getConfiguredStringList());
		
		assertEquals(supersetOf.getOperatorName().getValue(), supersetOf.toJSONObjectEntry().getKey());
		assertEquals(config, supersetOf.toJSONObjectEntry().getValue());
	}


	public void testEnsureCombinationIsAllowed()
		throws PolicyViolationException {

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.configure(Arrays.asList("RS256", "ES256"));

		ValueOperator value = new ValueOperator();
		value.configure(Arrays.asList("RS256", "ES256"));
		try {
			supersetOf.ensureCombinationIsAllowed(value);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with value is not allowed", e.getMessage());
		}

		AddOperator add = new AddOperator();
		add.configure(Arrays.asList("RS256", "ES256"));
		supersetOf.ensureCombinationIsAllowed(add);

		add = new AddOperator();
		add.configure(Arrays.asList("RS256", "ES256", "PS256"));
		supersetOf.ensureCombinationIsAllowed(add);

		add = new AddOperator();
		add.configure(Arrays.asList("RS256", "PS256"));
		try {
			supersetOf.ensureCombinationIsAllowed(add);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with add is not allowed: The values of add MUST be a superset of the values of superset_of", e.getMessage());
		}

		add = new AddOperator();
		add.configure(Collections.singletonList("RS256"));
		try {
			supersetOf.ensureCombinationIsAllowed(add);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with add is not allowed: The values of add MUST be a superset of the values of superset_of", e.getMessage());
		}

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure(Arrays.asList("RS256", "ES256"));
		supersetOf.ensureCombinationIsAllowed(defaultOp);

		defaultOp = new DefaultOperator();
		defaultOp.configure(Arrays.asList("RS256", "ES256", "PS256"));
		supersetOf.ensureCombinationIsAllowed(defaultOp);

		defaultOp = new DefaultOperator();
		defaultOp.configure(Arrays.asList("RS256", "PS256"));
		try {
			supersetOf.ensureCombinationIsAllowed(defaultOp);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with default is not allowed: The values of default MUST be a superset of the values of superset_of", e.getMessage());
		}

		defaultOp = new DefaultOperator();
		defaultOp.configure(Collections.singletonList("RS256"));
		try {
			supersetOf.ensureCombinationIsAllowed(defaultOp);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with default is not allowed: The values of default MUST be a superset of the values of superset_of", e.getMessage());
		}

		EssentialOperator essential = new EssentialOperator();
		essential.configure(true);
		supersetOf.ensureCombinationIsAllowed(essential);

		essential = new EssentialOperator();
		essential.configure(false);
		supersetOf.ensureCombinationIsAllowed(essential);

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("RS256", "ES256"));
		try {
			supersetOf.ensureCombinationIsAllowed(oneOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with one_of is not allowed", e.getMessage());
		}

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("RS256", "ES256"));
		supersetOf.ensureCombinationIsAllowed(subsetOf);

		subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("RS256", "ES256", "PS256"));
		supersetOf.ensureCombinationIsAllowed(subsetOf);

		subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("RS256", "PS256"));
		try {
			supersetOf.ensureCombinationIsAllowed(subsetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with subset_of is not allowed: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}

		subsetOf = new SubsetOfOperator();
		subsetOf.configure(Collections.singletonList("RS256"));
		try {
			supersetOf.ensureCombinationIsAllowed(subsetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with subset_of is not allowed: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}
	}
	
	
	public void testMerge()
		throws PolicyViolationException {
		
		List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
		List<String> config_2 = Arrays.asList("openid", "eduperson", "address");
		
		SupersetOfOperator o1 = new SupersetOfOperator();
		o1.configure(config_1);
		SupersetOfOperator o2 = new SupersetOfOperator();
		o2.configure(config_2);

		SupersetOfOperator merged = (SupersetOfOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("openid", "eduperson", "phone", "address"), merged.getConfiguredStringList());
	}
	
	
	public void testMerge_noIntersection()
		throws PolicyViolationException {
		
		List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
		List<String> config_2 = Arrays.asList("email", "address");
		
		SupersetOfOperator o1 = new SupersetOfOperator();
		o1.configure(config_1);
		SupersetOfOperator o2 = new SupersetOfOperator();
		o2.configure(config_2);

		SupersetOfOperator merged = (SupersetOfOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("openid", "eduperson", "phone", "email", "address"), merged.getConfiguredStringList());
	}
}
