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


public class OneOfOperatorTest extends TestCase {
	
	
	public void testOneOf()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("ES256", "ES384", "ES512");
		
		OneOfOperator oneOf = new OneOfOperator();
		assertEquals(new OperatorName("one_of"), oneOf.getOperatorName());
		oneOf.configure(config);
		assertEquals(config, oneOf.getConfiguredStringList());
		
		assertEquals("ES384", oneOf.apply("ES384"));
	}
	
	
	public void testOneOfNegative() {
		
		List<String> config = Arrays.asList("ES256", "ES384", "ES512");
		
		OneOfOperator oneOf = new OneOfOperator();
		assertEquals(new OperatorName("one_of"), oneOf.getOperatorName());
		oneOf.configure(config);
		assertEquals(config, oneOf.getConfiguredStringList());
		
		try {
			oneOf.apply("PS256");
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value PS256 not in one_of: [ES256, ES384, ES512]", e.getMessage());
		}
	}


	public void testOneOf_noMetadataParameter()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("ES256", "ES384", "ES512");

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(config);

		assertNull(oneOf.apply(null));
	}


	public void testOneOfEmptyConfiguration() {

		List<String> config = Collections.emptyList();

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(config);
		assertEquals(config, oneOf.getConfiguredStringList());

		try {
			oneOf.apply("PS256");
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value PS256 not in one_of: []", e.getMessage());
		}
	}


	public void testOneOf_unsupportedType_boolean() {

		List<String> config = Arrays.asList("ES256", "ES384", "ES512");

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(config);

		try {
			oneOf.apply(true);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value true not in one_of: [ES256, ES384, ES512]", e.getMessage());
		}
	}


	public void testOneOf_unsupportedType_number() {

		List<String> config = Arrays.asList("ES256", "ES384", "ES512");

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(config);

		try {
			oneOf.apply(3.14);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Value 3.14 not in one_of: [ES256, ES384, ES512]", e.getMessage());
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
		throws ParseException {
		
		OneOfOperator oneof = new OneOfOperator();
		List<String> config = Arrays.asList("ES256", "ES384", "ES512");
		oneof.parseConfiguration(config);
		assertEquals(config, oneof.getConfiguredStringList());
		
		assertEquals(oneof.getOperatorName().getValue(), oneof.toJSONObjectEntry().getKey());
		assertEquals(config, oneof.toJSONObjectEntry().getValue());
	}


	public void testEnsureCombinationIsAllowed()
		throws PolicyViolationException {

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("RS256", "ES256"));

		try {
			AddOperator add = new AddOperator();
			add.configure(Collections.singletonList("PS256"));
			oneOf.ensureCombinationIsAllowed(add);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with add is not allowed", e.getMessage());
		}

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure("RS256");
		oneOf.ensureCombinationIsAllowed(defaultOp);

		defaultOp = new DefaultOperator();
		defaultOp.configure("PS256");
		try {
			oneOf.ensureCombinationIsAllowed(defaultOp);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with default is not allowed: The value of default MUST be among the one_of values", e.getMessage());
		}

		defaultOp = new DefaultOperator();
		defaultOp.configure(Arrays.asList("RS256", "ES256"));
		try {
			oneOf.ensureCombinationIsAllowed(defaultOp);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with default is not allowed: The value of default MUST be among the one_of values", e.getMessage());
		}

		EssentialOperator essential = new EssentialOperator();
		essential.configure(true);
		defaultOp.ensureCombinationIsAllowed(essential);

		essential = new EssentialOperator();
		essential.configure(false);
		defaultOp.ensureCombinationIsAllowed(essential);

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Collections.singletonList("RS256"));
		try {
			oneOf.ensureCombinationIsAllowed(subsetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with subset_of is not allowed", e.getMessage());
		}

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("RS256"));
		try {
			oneOf.ensureCombinationIsAllowed(supersetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with superset_of is not allowed", e.getMessage());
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
		
		assertEquals(Arrays.asList("ES256", "ES384", "ES512"), merged.getConfiguredStringList());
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
