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
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.framework.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.framework.PolicyViolationException;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


public class AddOperatorTest extends TestCase {
	

	public void testStringListParam()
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


	public void testResultImmutable()
		throws PolicyViolationException {

		AddOperator add = new AddOperator();
		add.configure(Collections.singletonList("c"));

		List<String> result = (List<String>)add.apply(Arrays.asList("a", "b"));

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
	
	
	public void testParseConfig_stringList()
		throws ParseException {
		
		AddOperator add = new AddOperator();
		String json = "[\"support@federation.example.com\",\"admin@federation.example.com\"]";
		add.parseConfiguration(JSONArrayUtils.parse(json));
		assertEquals(Arrays.asList("support@federation.example.com", "admin@federation.example.com"), add.getConfiguredStringList());
	}
	
	
	public void testParseConfig_stringList_itemNotString() {
		
		try {
			new AddOperator().parseConfiguration(JSONArrayUtils.parse("[\"support@federation.example.com\", 1]"));
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal add operator configuration", e.getMessage());
		}
	}


	public void testCombinationIsAllowed()
		throws PolicyViolationException {

		AddOperator add = new AddOperator();
		add.configure(Arrays.asList("support@example.com", "admin@example.com"));

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure("webmaster@example.com");
		add.ensureCombinationIsAllowed(defaultOp);

		EssentialOperator essential = new EssentialOperator();
		essential.configure(true);
		add.ensureCombinationIsAllowed(essential);

		essential = new EssentialOperator();
		essential.configure(false);
		add.ensureCombinationIsAllowed(essential);

		try {
			OneOfOperator oneOf = new OneOfOperator();
			oneOf.configure(Arrays.asList("RS256", "ES256"));
			add.ensureCombinationIsAllowed(oneOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Combination with one_of is not allowed", e.getMessage());
		}

		// subset_of check
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("support@example.com", "admin@example.com", "webmaster@example.com"));
		add.ensureCombinationIsAllowed(subsetOf);

		// subset_of check fails
		subsetOf = new SubsetOfOperator();
		subsetOf.configure(Collections.singletonList("support@example.com"));
		try {
			add.ensureCombinationIsAllowed(subsetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with subset_of is not allowed: The values of add must be a subset of the values of subset_of", e.getMessage());
		}

		// superset_of check
		SupersetOfOperator supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("support@example.com"));
		add.ensureCombinationIsAllowed(supersetOf);

		supersetOf = new SupersetOfOperator();
		supersetOf.configure(Collections.singletonList("webmaster@example.com"));
		try {
			add.ensureCombinationIsAllowed(supersetOf);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("This combination with subset_of is not allowed: The values of add must be a superset of the values of superset_of", e.getMessage());
		}
	}
	
	
	public void testMerge_singletonStringList_singletonStringList()
		throws PolicyViolationException {
		
		AddOperator o1 = new AddOperator();
		o1.configure(Collections.singletonList("a"));
		
		AddOperator o2 = new AddOperator();
		o2.configure(Collections.singletonList("b"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("a", "b"), merged.getConfiguredStringList());
	}
	
	
	public void testMerge_singletonStringList_stringList() throws PolicyViolationException {
		
		AddOperator o1 = new AddOperator();
		o1.configure(Collections.singletonList("a"));
		
		AddOperator o2 = new AddOperator();
		o2.configure(Arrays.asList("b", "c"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("a", "b", "c"), merged.getConfiguredStringList());
	}
	
	
	public void testMerge_stringList_stringList() throws PolicyViolationException {
		
		AddOperator o1 = new AddOperator();
		o1.configure(Arrays.asList("a", "b"));
		
		AddOperator o2 = new AddOperator();
		o2.configure(Arrays.asList("c", "d"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);
		
		assertEquals(Arrays.asList("a", "b", "c", "d"), merged.getConfiguredStringList());
	}


	public void testMerge_stringList_stringList_noDuplicates() throws PolicyViolationException {

		AddOperator o1 = new AddOperator();
		o1.configure(Arrays.asList("a", "b"));

		AddOperator o2 = new AddOperator();
		o2.configure(Arrays.asList("b", "c"));

		AddOperator merged = (AddOperator) o1.mergeSubordinate(o2);

		assertEquals(Arrays.asList("a", "b", "c"), merged.getConfiguredStringList());
	}
}
