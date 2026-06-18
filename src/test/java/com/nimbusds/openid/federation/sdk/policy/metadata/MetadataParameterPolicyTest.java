/*
 * oauth2-oidc-sdk 
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.policy.metadata;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataParameterPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.AdditionalOperators;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.GTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.LTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.*;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;
import org.junit.Assert;
import org.junit.Test;

import java.util.*;

import static org.junit.Assert.*;


public class MetadataParameterPolicyTest {


        @Test
        public void testConstructor_1() throws PolicyViolationException {
		
		String name = "scope";
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "eduperson", "phone"));
		
		MetadataParameterPolicy policy = new MetadataParameterPolicy(name, subsetOf);
		assertEquals(StandardOperators.INSTANCE, policy.getOperatorSchema());
		
		assertEquals(name, policy.getKey());
		assertEquals(name, policy.getMetadataParameterName());
		
		assertEquals(Collections.singletonList(subsetOf), policy.getValue());
		assertEquals(Collections.singletonList(subsetOf), policy.getOperators());
		
		Map<OperatorName, Operator> map = policy.getOperatorsMap();
		assertEquals(subsetOf, map.get(subsetOf.getOperatorName()));
		assertEquals(1, map.size());
		
		List<String> parameter = Arrays.asList("openid", "email");
		assertEquals(Collections.singletonList("openid"), policy.apply(parameter));
	}


	@Test(expected = IllegalArgumentException.class)
	public void testConstructor_1_nullParameterName() throws PolicyViolationException {

		new MetadataParameterPolicy(null, Collections.emptyList());
	}


        @Test(expected = NullPointerException.class)
        public void testConstructor_1_nullOperator() throws PolicyViolationException {

		String name = "scope";
		new MetadataParameterPolicy(name, (Operator) null);
	}


        @Test
        public void testConstructor_2() throws PolicyViolationException {

		String name = "scope";
		EssentialOperator essential = EssentialOperator.create(true);
		SupersetOfOperator supersetOf = SupersetOfOperator.create(Collections.singletonList("openid"));
		List<Operator> operators = Arrays.asList((Operator)essential, supersetOf);

		MetadataParameterPolicy policy = new MetadataParameterPolicy(name, operators);
		assertEquals(StandardOperators.INSTANCE, policy.getOperatorSchema());

		assertEquals(name, policy.getKey());
		assertEquals(name, policy.getMetadataParameterName());

		assertEquals(operators, policy.getValue());
		assertEquals(operators, policy.getOperators());

		Map<OperatorName, Operator> map = policy.getOperatorsMap();
		assertEquals(essential, map.get(essential.getOperatorName()));
		assertEquals(2, map.size());

		List<String> parameter = Arrays.asList("openid", "email");
		assertEquals(Arrays.asList("openid", "email"), policy.apply(parameter));
	}


        @Test
        public void testConstructor_2_nullOperators() throws PolicyViolationException {
		
		MetadataParameterPolicy policy = new MetadataParameterPolicy("scope", (List<Operator>)null);
		assertEquals(StandardOperators.INSTANCE, policy.getOperatorSchema());
		
		assertEquals("scope", policy.getKey());
		assertEquals("scope", policy.getMetadataParameterName());
		
		assertTrue(policy.getValue().isEmpty());
		assertTrue(policy.getOperators().isEmpty());
		
		assertTrue(policy.getOperatorsMap().isEmpty());
	}


        @Test
        public void testConstructor_2_operatorFactoryArgument() throws PolicyViolationException {

		OperatorSchema overriddenFactory = new StandardOperators() {};

		MetadataParameterPolicy policy = new MetadataParameterPolicy("scope", Collections.emptyList(), overriddenFactory);
		assertEquals(overriddenFactory, policy.getOperatorSchema());
		assertNotSame(StandardOperators.INSTANCE, policy.getOperatorSchema());
	}


	@Test
	public void testApply_emptyOperatorsList()
		throws PolicyViolationException {

		MetadataParameterPolicy policy = new MetadataParameterPolicy("some_param", Collections.emptyList());

		assertEquals("test_value", policy.apply("test_value"));
		assertNull(policy.apply(null));
		assertEquals(Arrays.asList("a", "b"), policy.apply(Arrays.asList("a", "b")));
	}


        @Test
        public void testConstructor_illegalCombination() {

		OneOfOperator oneOf = OneOfOperator.create(Arrays.asList("RS256", "ES256"));
		SupersetOfOperator supersetOf = SupersetOfOperator.create(Collections.singletonList("openid"));
		List<Operator> operators = Arrays.asList((Operator)oneOf, supersetOf);

		try {
			new MetadataParameterPolicy("scope", operators);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal one_of / superset_of operator combination", e.getMessage());
		}
	}


        @Test
        public void testEmulateEqualityCheck() throws ParseException, PolicyViolationException {

		String json =
			"{" +
			"\"subset_of\": [\"a\",\"b\"]," +
			"\"superset_of\": [\"a\",\"b\"]" +
			"}";

		JSONObject spec = JSONObjectUtils.parse(json);

		MetadataParameterPolicy policy = MetadataParameterPolicy.parse("some_param", spec, null);

		// ok
		assertEquals(Arrays.asList("a", "b"), policy.apply(Arrays.asList("a", "b")));

		// ok
		try {
			policy.apply(Collections.singletonList("a"));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid some_param: Failed superset_of check", e.getMessage());
		}

		// input modified!
		assertEquals(Arrays.asList("a", "b"), policy.apply(Arrays.asList("a", "b", "c")));
	}


        @Test
        public void testValueOperator() throws ParseException, PolicyViolationException {

		String json =
			"{" +
			"\"value\": \"a\"" +
			"}";

		JSONObject spec = JSONObjectUtils.parse(json);

		MetadataParameterPolicy policy = MetadataParameterPolicy.parse("some_param", spec, null);

		assertEquals("a", policy.apply("b"));
		assertEquals("a", policy.apply(null));
		assertEquals("a", policy.apply("a"));
	}


        @Test
        public void testValueOperator_combinations()
		throws PolicyViolationException {

		ValueOperator value = ValueOperator.create("PS256");

		// pass
		new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) value, EssentialOperator.create(true)));
		new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) value, EssentialOperator.create(false)));

		// fail
		DefaultOperator defaultOp = DefaultOperator.create("PS256");
		AddOperator add = AddOperator.create(Arrays.asList("ES256", "ES384", "ES512"));
		OneOfOperator oneOf = OneOfOperator.create(Arrays.asList("PS256", "RS256", "ES256"));
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("PS256", "RS256"));
		SupersetOfOperator supersetOf = SupersetOfOperator.create(Arrays.asList("PS256", "RS256"));

		for (Operator other: Arrays.asList((Operator)defaultOp, add, oneOf, subsetOf, supersetOf)) {
			try {
				new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList(value, other));
				fail();
			} catch (PolicyViolationException e) {
				assertEquals("Illegal value / " + other.getOperatorName() + " operator combination", e.getMessage());
			}
		}
	}


	@Test
	public void testValueOperator_variousInputTypes()
		throws PolicyViolationException {

		ValueOperator value = ValueOperator.create(Arrays.asList("a", "b"));
		MetadataParameterPolicy policy = new MetadataParameterPolicy("param", value);

		assertEquals(Arrays.asList("a", "b"), policy.apply(Arrays.asList("x", "y")));
		assertEquals(Arrays.asList("a", "b"), policy.apply("single"));
		assertEquals(Arrays.asList("a", "b"), policy.apply(null));
	}


        @Test
        public void testDefaultOperator_stringConfig_combinations()
		throws PolicyViolationException {

		DefaultOperator defaultOp = DefaultOperator.create("RS256");

		// pass
		new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, AddOperator.create(Collections.singletonList("ES256"))));
		new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, AddOperator.create(Collections.singletonList("RS256"))));
		new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, OneOfOperator.create(Arrays.asList("RS256", "ES256"))));

		try {
			new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, ValueOperator.create("RS256")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / value operator combination", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, OneOfOperator.create(Arrays.asList("PS256", "PS384", "PS512"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / one_of operator combination: The value of default MUST be among the one_of values", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, SubsetOfOperator.create(Collections.singletonList("RS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / subset_of operator combination: The configured operator value is not an array", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, SupersetOfOperator.create(Collections.singletonList("RS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / superset_of operator combination: The configured operator value is not an array", e.getMessage());
		}
	}


        @Test
        public void testDefaultOperator_stringArrayConfig_combinations()
		throws PolicyViolationException {

		DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("RS256", "ES256"));

		// pass
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, AddOperator.create(Collections.singletonList("ES256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, AddOperator.create(Collections.singletonList("RS256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, AddOperator.create(Collections.singletonList("PS256"))));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, EssentialOperator.create(true)));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, EssentialOperator.create(false)));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, SubsetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256"))));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, SupersetOfOperator.create(Collections.singletonList("RS256"))));

		// fail
		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, ValueOperator.create(Arrays.asList("RS256", "ES256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / value operator combination", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, OneOfOperator.create(Arrays.asList("RS256", "ES256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / one_of operator combination: The value of default MUST be among the one_of values", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, SubsetOfOperator.create(Collections.singletonList("RS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / subset_of operator combination: The values of default MUST be subset of the values of subset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, SupersetOfOperator.create(Collections.singletonList("PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / superset_of operator combination: The values of default MUST be a superset of the values of superset_of", e.getMessage());
		}
	}


        @Test
        public void testSubsetOfOperator_combinations()
		throws PolicyViolationException {

		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("RS256", "ES256"));

		// pass
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, AddOperator.create(Arrays.asList("RS256", "ES256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, AddOperator.create(Collections.singletonList("RS256"))));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, DefaultOperator.create(Arrays.asList("RS256", "ES256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, DefaultOperator.create(Collections.singletonList("RS256"))));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, EssentialOperator.create(true)));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, EssentialOperator.create(false)));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, SupersetOfOperator.create(Arrays.asList("RS256", "ES256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, SupersetOfOperator.create(Collections.singletonList("RS256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, SupersetOfOperator.create(Collections.singletonList("ES256"))));

		// fail
		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, ValueOperator.create(Arrays.asList("RS256", "ES256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal subset_of / value operator combination", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, AddOperator.create(Arrays.asList("RS256", "PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal subset_of / add operator combination: The values of add must be a subset of the values of subset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, DefaultOperator.create(Arrays.asList("RS256", "PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal subset_of / default operator combination: The values of default MUST be subset of the values of subset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, OneOfOperator.create(Arrays.asList("RS256", "ES256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal subset_of / one_of operator combination", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, SupersetOfOperator.create(Collections.singletonList("PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal subset_of / superset_of operator combination: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) subsetOf, SupersetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal subset_of / superset_of operator combination: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}
	}


        @Test
        public void testSupersetOfOperator_combinations()
		throws PolicyViolationException {

		SupersetOfOperator supersetOf = SupersetOfOperator.create(Arrays.asList("RS256", "ES256"));

		// pass
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, AddOperator.create(Arrays.asList("RS256", "ES256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, AddOperator.create(Arrays.asList("RS256", "ES256", "PS256"))));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, DefaultOperator.create(Arrays.asList("RS256", "ES256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, DefaultOperator.create(Arrays.asList("RS256", "ES256", "PS256"))));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, EssentialOperator.create(true)));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, EssentialOperator.create(false)));

		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, SubsetOfOperator.create(Arrays.asList("RS256", "ES256"))));
		new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, SubsetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256"))));

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, ValueOperator.create(Arrays.asList("RS256", "ES256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / value operator combination", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, AddOperator.create(Arrays.asList("RS256", "PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / add operator combination: The values of add must be a superset of the values of superset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, AddOperator.create(Collections.singletonList("RS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / add operator combination: The values of add must be a superset of the values of superset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, DefaultOperator.create(Arrays.asList("RS256", "PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / default operator combination: The values of default MUST be a superset of the values of superset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, DefaultOperator.create(Collections.singletonList("RS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / default operator combination: The values of default MUST be a superset of the values of superset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, OneOfOperator.create(Arrays.asList("RS256", "ES256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / one_of operator combination", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, SubsetOfOperator.create(Arrays.asList("RS256", "PS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / subset_of operator combination: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}

		try {
			new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) supersetOf, SubsetOfOperator.create(Collections.singletonList("RS256"))));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal superset_of / subset_of operator combination: The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
		}
	}


        @Test
        public void testParse_illegalCombination() throws ParseException {

		String json =
			"{" +
			"\"value\": \"a\"," +
			"\"default\": \"b\"" +
			"}";

		JSONObject spec = JSONObjectUtils.parse(json);

		try {
			MetadataParameterPolicy.parse("some_param", spec, null);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal default / value operator combination", e.getMessage());
		}
	}


	@Test
	public void testEssentialOperator_trueWithMissingParameter()
		throws PolicyViolationException {

		EssentialOperator essential = EssentialOperator.create(true);
		MetadataParameterPolicy policy = new MetadataParameterPolicy("some_param", essential);

		try {
			policy.apply(null);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid some_param: Failed essential check", e.getMessage());
		}
	}


        @Test
        public void testEssentialOperator_voluntary_ignoreOpsWhenMetadataParameterIsMissing()
		throws PolicyViolationException {

		// explicit voluntary
		final EssentialOperator essential = EssentialOperator.create(false);

		// one_of
		OneOfOperator oneOf = OneOfOperator.create(Arrays.asList("a", "b"));
		MetadataParameterPolicy policy = new MetadataParameterPolicy(
			"some_param",
			Arrays.asList(essential, oneOf)
		);
		assertNull(policy.apply(null));

		// superset_of
		SupersetOfOperator supersetOf = SupersetOfOperator.create(Arrays.asList("a", "b"));
		policy = new MetadataParameterPolicy(
			"some_param",
			Arrays.asList(essential, supersetOf)
		);
		assertNull(policy.apply(null));

		// subset_of
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("a", "b"));
		policy = new MetadataParameterPolicy(
			"some_param",
			Arrays.asList(essential, subsetOf)
		);
		assertNull(policy.apply(null));
	}


	@Test
	public void testAddOperator_emptyList()
		throws PolicyViolationException {

		AddOperator add = AddOperator.create(Collections.<String>emptyList());
		MetadataParameterPolicy policy = new MetadataParameterPolicy("contacts", add);

		assertEquals(Collections.singletonList("a@example.com"), policy.apply(Collections.singletonList("a@example.com")));
		assertEquals(Collections.emptyList(), policy.apply(null));
	}


	@Test
	public void testOneOfOperator_singleValue()
		throws PolicyViolationException {

		OneOfOperator oneOf = OneOfOperator.create(Collections.singletonList("RS256"));
		MetadataParameterPolicy policy = new MetadataParameterPolicy("alg", oneOf);

		assertEquals("RS256", policy.apply("RS256"));

		try {
			policy.apply("ES256");
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid alg: Failed one_of check", e.getMessage());
		}
	}


        @Test
        public void testVoluntary_ignoreOpsWhenMetadataParameterIsMissing()
		throws PolicyViolationException {

		// one_of
		OneOfOperator oneOf = OneOfOperator.create(Arrays.asList("a", "b"));
		MetadataParameterPolicy policyEntry = new MetadataParameterPolicy(
			"some_param",
			Collections.singletonList(oneOf)
		);
		assertNull(policyEntry.apply(null));

		// superset_of
		SupersetOfOperator supersetOf = SupersetOfOperator.create(Arrays.asList("a", "b"));
		policyEntry = new MetadataParameterPolicy(
			"some_param",
			Collections.singletonList(supersetOf)
		);
		assertNull(policyEntry.apply(null));

		// subset_of
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("a", "b"));
		policyEntry = new MetadataParameterPolicy(
			"some_param",
			Collections.singletonList(subsetOf)
		);
		assertNull(policyEntry.apply(null));
	}


        @Test
        public void testCombination_default_essential() throws PolicyViolationException {

		DefaultOperator defaultOp = DefaultOperator.create("a");

		EssentialOperator essential = EssentialOperator.create(true);

		MetadataParameterPolicy policyEntry = new MetadataParameterPolicy(
			"some_param",
			Arrays.asList(defaultOp, essential)
		);

		assertEquals("b", policyEntry.apply("b"));
		assertEquals("a", policyEntry.apply(null));
		assertEquals("a", policyEntry.apply("a"));
	}


        @Test
        public void testPolicyViolationException_essential_subsetOfRemovingParameter() throws PolicyViolationException {

		// essential
		EssentialOperator essential = EssentialOperator.create(true);

		// subset_of
		SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("a", "b"));

		MetadataParameterPolicy policyEntry = new MetadataParameterPolicy(
			"some_param",
			Arrays.asList(essential, subsetOf)
		);

		try {
			policyEntry.apply(Arrays.asList("c", "d"));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid some_param: Failed essential check", e.getMessage());
		}
	}
	

	// https://openid.bitbucket.io/connect/openid-federation-1_0.html#name-policy-combination-example
        @Test
        public void testCombinationExample_grantTypes() throws ParseException, PolicyViolationException {
		
		String federationPolicyJSON =
			"{" +
			"      \"subset_of\": [\"authorization_code\", \"implicit\", \"refresh_token\"]," +
			"      \"superset_of\": [\"authorization_code\"]," +
			"      \"default\": [\"authorization_code\", \"refresh_token\"]" +
			"}";

		MetadataParameterPolicy federationPolicy = MetadataParameterPolicy.parse(
			"grant_types",
			JSONObjectUtils.parse(federationPolicyJSON),
			null);

		for (Operator op: federationPolicy.getOperators()) {
			if (op instanceof SubsetOfOperator) {
				SubsetOfOperator subsetOf = (SubsetOfOperator) op;
				assertEquals(Arrays.asList("authorization_code", "implicit", "refresh_token"), subsetOf.getConfiguredJSONArray());
			} else if (op instanceof SupersetOfOperator) {
				SupersetOfOperator supersetOf = (SupersetOfOperator) op;
				assertEquals(Collections.singletonList("authorization_code"), supersetOf.getConfiguredJSONArray());
			} else if (op instanceof DefaultOperator) {
				DefaultOperator defaultOp = (DefaultOperator) op;
				assertEquals(Arrays.asList("authorization_code", "refresh_token"), defaultOp.getConfiguredValue());
			}
		}
		assertEquals(3, federationPolicy.getOperators().size());

		String orgPolicyJSON =
			"{" +
			"      \"subset_of\": [\"authorization_code\", \"refresh_token\"]," +
			"      \"default\": [\"authorization_code\", \"refresh_token\"]" +
			"}";

		MetadataParameterPolicy orgPolicy = MetadataParameterPolicy.parse(
			"grant_types",
			JSONObjectUtils.parse(orgPolicyJSON),
			null);

		for (Operator op: orgPolicy.getOperators()) {
			if (op instanceof SubsetOfOperator) {
				SubsetOfOperator subsetOf = (SubsetOfOperator) op;
				assertEquals(Arrays.asList("authorization_code", "refresh_token"), subsetOf.getConfiguredJSONArray());
			} else if (op instanceof DefaultOperator) {
				DefaultOperator defaultOp = (DefaultOperator) op;
				assertEquals(Arrays.asList("authorization_code", "refresh_token"), defaultOp.getConfiguredValue());
			}
		}
		assertEquals(2, orgPolicy.getOperators().size());

		// Expected combination
		//     "grant_types": {
		//      "subset_of": ["authorization_code", "refresh_token"],
		//      "superset_of": ["authorization_code"],
		//      "default": ["authorization_code", "refresh_token"]
		//    }
		MetadataParameterPolicy combined = federationPolicy.combineSubordinate(orgPolicy);
		for (Operator op: combined.getOperators()) {
			if (op instanceof SubsetOfOperator) {
				SubsetOfOperator subsetOf = (SubsetOfOperator) op;
				assertEquals(Arrays.asList("authorization_code", "refresh_token"), subsetOf.getConfiguredJSONArray());
			} else if (op instanceof SupersetOfOperator) {
				SupersetOfOperator supersetOf = (SupersetOfOperator) op;
				assertEquals(Collections.singletonList("authorization_code"), supersetOf.getConfiguredJSONArray());
			} else if (op instanceof DefaultOperator) {
				DefaultOperator defaultOp = (DefaultOperator) op;
				assertEquals(Arrays.asList("authorization_code", "refresh_token"), defaultOp.getConfiguredValue());
			}
		}
		assertEquals(3, combined.getOperators().size());
	}


	// https://openid.bitbucket.io/connect/openid-federation-1_0.html#section-6.1.5
        @Test
        public void testCombinationExample_tokenEndpointAuthMethod()
		throws ParseException, PolicyViolationException {

		String federationPolicyJSON =
			"{" +
			"      \"one_of\": [\"client_secret_post\",\"client_secret_basic\"]" +
			"}";

		MetadataParameterPolicy federationPolicy = MetadataParameterPolicy.parse(
			"token_endpoint_auth_method",
			JSONObjectUtils.parse(federationPolicyJSON),
			null);

		for (Operator op: federationPolicy.getOperators()) {
			if (op instanceof OneOfOperator) {
				OneOfOperator oneOf = (OneOfOperator) op;
				assertEquals(Arrays.asList("client_secret_post","client_secret_basic"), oneOf.getConfiguredJSONArray());
			}
		}
		assertEquals(1, federationPolicy.getOperators().size());

		String orgPolicyJSON =
			"{" +
			"      \"one_of\": [\"client_secret_post\",\"client_secret_basic\"]," +
			"      \"default\": \"client_secret_basic\"" +
			"}";

		MetadataParameterPolicy orgPolicy = MetadataParameterPolicy.parse(
			"token_endpoint_auth_method",
			JSONObjectUtils.parse(orgPolicyJSON),
			null);

		for (Operator op: orgPolicy.getOperators()) {
			if (op instanceof OneOfOperator) {
				OneOfOperator oneOf = (OneOfOperator) op;
				assertEquals(Arrays.asList("client_secret_post","client_secret_basic"), oneOf.getConfiguredJSONArray());
			} else if (op instanceof DefaultOperator) {
				DefaultOperator defaultOp = (DefaultOperator) op;
				assertEquals("client_secret_basic", defaultOp.getConfiguredValue());
			}
		}
		assertEquals(2, orgPolicy.getOperators().size());

		// Expected combination
		//     "token_endpoint_auth_method": {
		//      "one_of": [
		//        "client_secret_post",
		//        "client_secret_basic"
		//      ],
		//      "default": "client_secret_basic"
		//    }
		MetadataParameterPolicy combined = federationPolicy.combineSubordinate(orgPolicy);
		for (Operator op: combined.getOperators()) {
			if (op instanceof OneOfOperator) {
				OneOfOperator oneOf = (OneOfOperator) op;
				assertEquals(Arrays.asList("client_secret_post","client_secret_basic"), oneOf.getConfiguredJSONArray());
			} else if (op instanceof DefaultOperator) {
				DefaultOperator defaultOp = (DefaultOperator) op;
				assertEquals("client_secret_basic", defaultOp.getConfiguredValue());
			}
		}
		assertEquals(2, combined.getOperators().size());
	}


        @Test
        public void testCombinationExample_scope() throws ParseException, PolicyViolationException {
		
		MetadataParameterPolicy federationPolicy = MetadataParameterPolicy.parse(
			"scopes",
			JSONObjectUtils.parse(
				"{" +
				"    \"subset_of\": [\"openid\",\"eduperson\",\"phone\"]," +
				"    \"superset_of\": [\"openid\"]," +
				"    \"default\": [\"openid\",\"eduperson\"]" +
				"}"
			),
			null
		);
		
		MetadataParameterPolicy orgPolicy = MetadataParameterPolicy.parse(
			"scopes",
			JSONObjectUtils.parse(
				"{" +
				"    \"subset_of\": [\"openid\",\"eduperson\",\"address\"]," +
				"    \"default\": [\"openid\",\"eduperson\"]" +
				"}"
			),
			null
		);
		
		MetadataParameterPolicy combined = federationPolicy.combineSubordinate(orgPolicy);
		
		assertEquals("scopes", combined.getMetadataParameterName());
		
		SubsetOfOperator subsetOf = (SubsetOfOperator) combined.getOperatorsMap().get(SubsetOfOperator.NAME);
		assertEquals(Arrays.asList("openid", "eduperson"), subsetOf.getConfiguredJSONArray());
		
		SupersetOfOperator supersetOf = (SupersetOfOperator) combined.getOperatorsMap().get(SupersetOfOperator.NAME);
		assertEquals(Collections.singletonList("openid"), supersetOf.getConfiguredJSONArray());
		
		DefaultOperator defaultOp = (DefaultOperator) combined.getOperatorsMap().get(DefaultOperator.NAME);
		assertEquals(Arrays.asList("openid", "eduperson"), defaultOp.getConfiguredValue());
		
		assertEquals(3, combined.getOperators().size());
	}


        @Test
        public void testCombinationExample_idTokenJWSAlg() throws ParseException, PolicyViolationException {
		
		MetadataParameterPolicy federationPolicy = MetadataParameterPolicy.parse(
			"id_token_signed_response_alg",
			JSONObjectUtils.parse(
				"{" +
				"    \"one_of\": [\"ES256\",\"ES384\",\"ES512\"]" +
				"}"
			),
			null
		);
		
		MetadataParameterPolicy orgPolicy = MetadataParameterPolicy.parse(
			"id_token_signed_response_alg",
			JSONObjectUtils.parse(
				"{" +
				"    \"one_of\": [\"ES256\",\"ES384\"]," +
				"    \"default\": \"ES256\"" +
				"}"
			),
			null
		);
		
		MetadataParameterPolicy combined = federationPolicy.combineSubordinate(orgPolicy);
		
		assertEquals("id_token_signed_response_alg", combined.getMetadataParameterName());
		
		OneOfOperator oneOf = (OneOfOperator) combined.getOperatorsMap().get(OneOfOperator.NAME);
		assertEquals(Arrays.asList("ES256", "ES384"), oneOf.getConfiguredJSONArray());
		
		DefaultOperator defaultOp = (DefaultOperator) combined.getOperatorsMap().get(DefaultOperator.NAME);
		assertEquals("ES256", defaultOp.getConfiguredValue());
		
		assertEquals(2, combined.getOperators().size());
	}


        @Test
        public void testCombinationExample_contacts() throws ParseException, PolicyViolationException {
		
		MetadataParameterPolicy federationPolicy = MetadataParameterPolicy.parse(
			"contacts",
			JSONObjectUtils.parse(
				"{" +
				"    \"add\": [\"helpdesk@federation.example.org\"]" +
				"}"
			),
			null
		);
		
		MetadataParameterPolicy orgPolicy = MetadataParameterPolicy.parse(
			"contacts",
			JSONObjectUtils.parse(
				"{" +
				"    \"add\": [\"helpdesk@org.example.org\"]" +
				"}"
			),
			null
		);
		
		MetadataParameterPolicy combined = federationPolicy.combineSubordinate(orgPolicy);
		
		assertEquals("contacts", combined.getMetadataParameterName());
		
		AddOperator addOperation = (AddOperator) combined.getOperatorsMap().get(AddOperator.NAME);
		assertEquals(Arrays.asList("helpdesk@federation.example.org", "helpdesk@org.example.org"), addOperation.getConfiguredJSONArray());
		
		assertEquals(1, combined.getOperators().size());
	}


	@Test
	public void testCombineSubordinate_identicalPolicies()
		throws PolicyViolationException {

		DefaultOperator defaultOp = DefaultOperator.create("value");
		MetadataParameterPolicy policy1 = new MetadataParameterPolicy("param", defaultOp);
		MetadataParameterPolicy policy2 = new MetadataParameterPolicy("param", defaultOp);

		MetadataParameterPolicy combined = policy1.combineSubordinate(policy2);

		assertEquals("param", combined.getMetadataParameterName());
		assertEquals(1, combined.getOperators().size());
		assertEquals("value", ((DefaultOperator) combined.getOperators().get(0)).getConfiguredValue());
	}


	@Test
	public void testCombineSubordinate_emptyOperators()
		throws PolicyViolationException {

		MetadataParameterPolicy policy1 = new MetadataParameterPolicy("param", Collections.emptyList());
		MetadataParameterPolicy policy2 = new MetadataParameterPolicy("param", Collections.emptyList());

		MetadataParameterPolicy combined = policy1.combineSubordinate(policy2);

		assertEquals("param", combined.getMetadataParameterName());
		assertTrue(combined.getOperators().isEmpty());
	}


        @Test
        public void testCombineSubordinate_paramNamesMismatch() {

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure(Collections.singletonList("openid"));

		try {
			new MetadataParameterPolicy("scopes", defaultOp)
				.combineSubordinate(new MetadataParameterPolicy("contacts", defaultOp));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The metadata parameter name of the subordinate policy does not match: contacts", e.getMessage());
		}
	}


	@Test
	public void testCombineSubordinate_preservesCustomOperatorSchema()
		throws Exception {

		JSONObject federationSpec = JSONObjectUtils.parse(
			"{" +
			"  \"lte\": 3600" +
			"}");

		JSONObject subordinateSpec = JSONObjectUtils.parse(
			"{" +
			"  \"lte\": 1800" +
			"}");

		Set<OperatorName> critical = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));

		MetadataParameterPolicy federationPolicy = MetadataParameterPolicy.parse(
			"default_max_age",
			federationSpec,
			critical,
			AdditionalOperators.INSTANCE);

		MetadataParameterPolicy subordinatePolicy = MetadataParameterPolicy.parse(
			"default_max_age",
			subordinateSpec,
			critical,
			AdditionalOperators.INSTANCE);

		MetadataParameterPolicy combined = federationPolicy.combineSubordinate(subordinatePolicy);

		assertSame(AdditionalOperators.INSTANCE, federationPolicy.getOperatorSchema());
		assertSame(AdditionalOperators.INSTANCE, subordinatePolicy.getOperatorSchema());
		assertSame(AdditionalOperators.INSTANCE, combined.getOperatorSchema());

		assertEquals(1800, combined.apply(1800));

		try {
			combined.apply(1801);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid default_max_age: Failed lte check", e.getMessage());
		}
	}


	@Test
	public void testCombineSubordinate_operatorSchemaMismatch()
		throws Exception {

		JSONObject additionalOperatorsSpec = JSONObjectUtils.parse(
			"{" +
			"  \"lte\": 3600" +
			"}");

		JSONObject standardOperatorsSpec = JSONObjectUtils.parse(
			"{" +
			"  \"default\": 1800" +
			"}");

		Set<OperatorName> critical = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));

		MetadataParameterPolicy federationPolicy = MetadataParameterPolicy.parse(
			"default_max_age",
			additionalOperatorsSpec,
			critical,
			AdditionalOperators.INSTANCE);

		MetadataParameterPolicy subordinatePolicy = MetadataParameterPolicy.parse(
			"default_max_age",
			standardOperatorsSpec,
			null);

		assertSame(AdditionalOperators.INSTANCE, federationPolicy.getOperatorSchema());
		assertSame(StandardOperators.INSTANCE, subordinatePolicy.getOperatorSchema());

		try {
			federationPolicy.combineSubordinate(subordinatePolicy);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("The subordinate policy operator schema does not match", e.getMessage());
		}
	}


        @Test
        public void testParse_policySpecMustNotBeNull()
		throws ParseException, PolicyViolationException {
		
		try {
			MetadataParameterPolicy.parse("scope", null, null);
			fail();
		} catch (NullPointerException e) {
			assertNotNull(e.getMessage());
		}
	}


        @Test
        public void testParse_ignoreUnsupportedOperator()
		throws ParseException, PolicyViolationException {
		
		JSONObject spec = new JSONObject();
		spec.put("regex", "read_[\\w]+");

		MetadataParameterPolicy policy = MetadataParameterPolicy.parse("scope", spec, null);

		assertEquals("scope", policy.getMetadataParameterName());
		assertEquals(0, policy.getOperators().size());
	}


        @Test
        public void testParse_criticalUnsupportedOperator()
		throws ParseException {

		JSONObject spec = new JSONObject();
		spec.put("regex", "read_[\\w]+");

		try {
			MetadataParameterPolicy.parse("scope", spec, Collections.singleton(new OperatorName("regex")));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported critical policy operator: regex", e.getMessage());
		}
	}


	@Test
	public void testParse_emptyOperatorsMap()
		throws ParseException, PolicyViolationException {

		JSONObject spec = new JSONObject();
		MetadataParameterPolicy policy = MetadataParameterPolicy.parse("some_param", spec, null);

		assertEquals("some_param", policy.getMetadataParameterName());
		assertTrue(policy.getOperators().isEmpty());
		assertTrue(policy.getOperatorsMap().isEmpty());
	}


        @Test
        public void testEmulateSetEquals()
		throws PolicyViolationException {

		MetadataParameterPolicy grantTypesPolicy = new MetadataParameterPolicy(
			"grant_types",
			Arrays.asList(
				(Operator) SubsetOfOperator.create(Arrays.asList("authorization_code", "refresh_token")),
				(Operator) SupersetOfOperator.create(Arrays.asList("authorization_code", "refresh_token"))
			)
		);

		assertEquals(Arrays.asList("authorization_code", "refresh_token"), grantTypesPolicy.apply(Arrays.asList("authorization_code", "refresh_token")));

		assertEquals(Arrays.asList("authorization_code", "refresh_token"), grantTypesPolicy.apply(Arrays.asList("authorization_code", "refresh_token", "implicit")));

		try {
			grantTypesPolicy.apply(Collections.singletonList("authorization_code"));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid grant_types: Failed superset_of check", e.getMessage());
		}
	}


	@Test
	public void testGetOperatorsMap_correctSize()
		throws PolicyViolationException {

		List<Operator> operators = Arrays.asList(
                        EssentialOperator.create(true),
                        DefaultOperator.create("value"),
                        AddOperator.create(Collections.singletonList("item"))
		);

		MetadataParameterPolicy policy = new MetadataParameterPolicy("param", operators);

		assertEquals(3, policy.getOperatorsMap().size());
		assertNotNull(policy.getOperatorsMap().get(EssentialOperator.NAME));
		assertNotNull(policy.getOperatorsMap().get(DefaultOperator.NAME));
		assertNotNull(policy.getOperatorsMap().get(AddOperator.NAME));
	}
}
