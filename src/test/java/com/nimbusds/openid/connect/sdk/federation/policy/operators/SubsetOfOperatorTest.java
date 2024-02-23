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


public class SubsetOfOperatorTest extends TestCase {
	
	
	public void testSubset_noMetadataParameter()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());
		
		assertNull(subsetOf.apply(null));
	}


	public void testSubset_1()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());

		List<String> param = Arrays.asList("code", "code id_token token", "code id_token");

		assertEquals(Arrays.asList("code", "code id_token"), subsetOf.apply(param));
	}


	public void testSubset_2()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());

		List<String> param = Collections.singletonList("code");

		assertEquals(Collections.singletonList("code"), subsetOf.apply(param));
	}


	public void testSubset_3()
		throws PolicyViolationException {

		List<String> config = Collections.singletonList("code");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());

		List<String> param = Arrays.asList("code", "code id_token token", "code id_token");

		assertEquals(Collections.singletonList("code"), subsetOf.apply(param));
	}
	
	
	public void testSubset_emptyIntersection()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());

		List<String> param = Collections.singletonList("id_token");

		assertNull(subsetOf.apply(param));
	}


	public void testSubset_parameterEqualsConfig()
		throws PolicyViolationException {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());

		List<String> param = config;

		assertEquals(config, subsetOf.apply(param));
	}


	public void testSubset_unsupportedType_boolean() {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(config);

		try {
			subsetOf.apply(true);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported type", e.getMessage());
		}
	}


	public void testSubset_unsupportedType_number() {

		List<String> config = Arrays.asList("code", "code token", "code id_token");

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(config);

		try {
			subsetOf.apply(3.14);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported type", e.getMessage());
		}
	}


	public void testEmptyConfiguration()
		throws PolicyViolationException {

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Collections.<String>emptyList());
		assertTrue(subsetOf.getConfiguredStringList().isEmpty());

		assertNull(subsetOf.apply(Arrays.asList("code", "id_token")));
	}
	
	
	public void testSubset_emptyParameter()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());
		
		assertNull(subsetOf.apply(Collections.<String>emptyList()));
	}
	
	
	public void testSubset_noParameter()
		throws PolicyViolationException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
		subsetOf.configure(config);
		assertEquals(config, subsetOf.getConfiguredStringList());
		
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
	
	
	public void testParseConfiguration()
		throws ParseException {
		
		List<String> config = Arrays.asList("code", "code token", "code id_token");
		
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.parseConfiguration(config);
		assertEquals(config, subsetOf.getConfiguredStringList());
		
		assertEquals(subsetOf.getOperatorName().getValue(), subsetOf.toJSONObjectEntry().getKey());
		assertEquals(config, subsetOf.toJSONObjectEntry().getValue());
	}


	public void testEnsureCombinationIsAllowed()
		throws PolicyViolationException {

		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("RS256", "ES256"));

		ValueOperator value = new ValueOperator();
		value.configure(Arrays.asList("RS256", "ES256"));
		try {
			subsetOf.ensureCombinationIsAllowed(value);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with value is not allowed", e.getMessage());
		}

		AddOperator add = new AddOperator();
		add.configure(Arrays.asList("RS256", "ES256"));
		subsetOf.ensureCombinationIsAllowed(add);

		add = new AddOperator();
		add.configure(Collections.singletonList("RS256"));
		subsetOf.ensureCombinationIsAllowed(add);

		add = new AddOperator();
		add.configure(Arrays.asList("RS256", "PS256"));
		try {
			subsetOf.ensureCombinationIsAllowed(add);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with add is not allowed: The values of add MUST be a subset of the values of subset_of", e.getMessage());
		}

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure(Arrays.asList("RS256", "ES256"));
		subsetOf.ensureCombinationIsAllowed(defaultOp);

		defaultOp = new DefaultOperator();
		defaultOp.configure(Collections.singletonList("RS256"));
		subsetOf.ensureCombinationIsAllowed(defaultOp);

		defaultOp = new DefaultOperator();
		defaultOp.configure(Arrays.asList("RS256", "PS256"));
		try {
			subsetOf.ensureCombinationIsAllowed(defaultOp);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with default is not allowed: The values of default MUST be subset of the values of subset_of", e.getMessage());
		}

		EssentialOperator essential = new EssentialOperator();
		essential.configure(true);
		subsetOf.ensureCombinationIsAllowed(essential);

		essential = new EssentialOperator();
		essential.configure(false);
		subsetOf.ensureCombinationIsAllowed(essential);

		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("RS256", "ES256"));
		try {
			subsetOf.ensureCombinationIsAllowed(oneOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with one_of is not allowed", e.getMessage());
		}

		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.configure(Arrays.asList("RS256", "ES256"));
		subsetOf.ensureCombinationIsAllowed(supersetOf);

		supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("RS256"));
		subsetOf.ensureCombinationIsAllowed(supersetOf);

		supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("ES256"));
		subsetOf.ensureCombinationIsAllowed(supersetOf);

		supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("PS256"));
		try {
			subsetOf.ensureCombinationIsAllowed(supersetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with superset_of is not allowed: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}

		supersetOf = new SupersetOfOperator();
		supersetOf.configure(Arrays.asList("RS256", "ES256", "PS256"));
		try {
			subsetOf.ensureCombinationIsAllowed(supersetOf);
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
		
		assertEquals(Arrays.asList("openid", "eduperson"), merged.getConfiguredStringList());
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
