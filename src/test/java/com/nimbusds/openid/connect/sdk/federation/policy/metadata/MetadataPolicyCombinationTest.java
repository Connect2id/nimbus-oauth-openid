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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;


public class MetadataPolicyCombinationTest extends TestCase {
	
	
	// https://openid.net/specs/openid-connect-federation-1_0.html#rfc.section.4.1.3.1
	public void testExample() throws ParseException, PolicyViolationException {
	
		String federationRpPolicyJSON =
			"{" +
			"  \"scopes\": {" +
			"    \"subset_of\": [\"openid\",\"eduperson\",\"phone\"]," +
			"    \"superset_of\": [\"openid\"]," +
			"    \"default\": [\"openid\",\"eduperson\"]" +
			"  }," +
			"  \"id_token_signed_response_alg\": {" +
			"    \"one_of\": [\"ES256\",\"ES384\",\"ES512\"]" +
			"  }," +
			"  \"contacts\": {" +
			"    \"add\": [\"helpdesk@federation.example.org\"]" +
			"  }," +
			"  \"application_type\": {" +
			"    \"value\": \"web\"" +
			"  }" +
			"}";
		
		String intermediateRpPolicyJSON =
			"{" +
			"  \"scopes\": {" +
			"    \"subset_of\": [\"openid\",\"eduperson\",\"address\"]," +
			"    \"default\": [\"openid\",\"eduperson\"]" +
			"  }," +
			"  \"id_token_signed_response_alg\": {" +
			"    \"one_of\": [\"ES256\",\"ES384\"]," +
			"    \"default\": \"ES256\"" +
			"  }," +
			"  \"contacts\": {" +
			"    \"add\": [\"helpdesk@org.example.org\"]" +
			"  }" +
			"}";
		
		MetadataPolicy federationRpPolicy = MetadataPolicy.parse(federationRpPolicyJSON, null);
		MetadataPolicy intermediateRpPolicy = MetadataPolicy.parse(intermediateRpPolicyJSON, null);
		
		MetadataPolicy combinedRpPolicy = federationRpPolicy.mergeSubordinate(intermediateRpPolicy);
		
		String expectedMergedRpPolicyJSON =
			"{" +
			"  \"scopes\": {" +
			"    \"subset_of\": [\"openid\",\"eduperson\"]," +
			"    \"superset_of\": [\"openid\"]," +
			"    \"default\": [\"openid\",\"eduperson\"]" +
			"  }," +
			"  \"id_token_signed_response_alg\": {" +
			"    \"one_of\": [\"ES256\",\"ES384\"]," +
			"    \"default\": \"ES256\"" +
			"  }," +
			"  \"contacts\": {" +
			"    \"add\": [\"helpdesk@federation.example.org\",\"helpdesk@org.example.org\"]" +
			"  }," +
			"  \"application_type\": {" +
			"    \"value\": \"web\"" +
			"  }" +
			"}";
		
		assertEquals(JSONObjectUtils.parse(expectedMergedRpPolicyJSON), combinedRpPolicy.toJSONObject());
	}


	public void testScenario_value_default() throws Exception {

		String policy_TA_JSON = "{\"value\": \"ES256\"}";
		String policy_INT1_JSON = "{\"default\": \"RS256\"}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);

		MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);
		assertEquals("{\"default\":\"RS256\",\"value\":\"ES256\"}", merged.toJSONObject().toJSONString());

		assertEquals("ES256", merged.apply(null));
		assertEquals("ES256", merged.apply("RS256"));
		assertEquals("ES256", merged.apply("EdDSA"));
	}


	public void testScenario_valueNull_default() throws Exception {

		String policy_TA_JSON = "{\"value\": null}";
		String policy_INT1_JSON = "{\"default\": \"RS256\"}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);

		try {
			policy_1.combineSubordinate(policy_2);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal value / default operator combination: The value must be non-null", e.getMessage());
		}
	}


	public void testScenario_valueEmptyArray_subsetOf() throws Exception {

		String policy_TA_JSON = "{\"value\": []}";
		String policy_INT1_JSON = "{\"subset_of\" : [\"authorization_code\"]}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);

		MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);

		assertEquals("{\"subset_of\":[\"authorization_code\"],\"value\":[]}", merged.toJSONObject().toJSONString());

		assertEquals(Collections.emptyList(), merged.apply(Collections.singletonList("authorization_code")));
	}


	public void testScenario_valueNull_essentialTrue() throws Exception {

		String policy_TA_JSON = "{\"value\": null}";
		String policy_INT1_JSON = "{\"essential\" : true}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);

		try{
			policy_1.combineSubordinate(policy_2);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Illegal value / essential operator combination: The value must be non-null when essential is true", e.getMessage());
		}
	}


	public void testScenario_valueNull_essentialFalse() throws Exception {

		String policy_TA_JSON = "{\"value\": null}";
		String policy_INT1_JSON = "{\"essential\" : false}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);

		MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);

		assertEquals("{\"value\":null,\"essential\":false}", merged.toJSONObject().toJSONString());

		assertNull(merged.apply("RS256"));
		assertNull(merged.apply(null));
	}


	public void testScenario_add_add_supersetOf() throws Exception {

		String policy_TA_JSON = "{\"add\": [\"A\"]}";
		String policy_INT1_JSON = "{\"add\": [\"B\"]}";
		String policy_INT2_JSON = "{\"superset_of\": [\"A\",\"B\"]}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);
		MetadataParameterPolicy policy_3 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT2_JSON), null);

		MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);
		merged = merged.combineSubordinate(policy_3);

		assertEquals("{\"add\":[\"A\",\"B\"],\"superset_of\":[\"A\",\"B\"]}", merged.toJSONObject().toJSONString());

		assertEquals(Arrays.asList("A", "B"), merged.apply(Collections.emptyList()));
		assertEquals(Arrays.asList("C", "A", "B"), merged.apply(Collections.singletonList("C")));
		assertEquals(Arrays.asList("C", "D", "A", "B"), merged.apply(Arrays.asList("C", "D")));
	}


	public void testScenario_supersetOf_add_add() throws Exception {

		String policy_TA_JSON = "{\"superset_of\": [\"A\",\"B\"]}";
		String policy_INT1_JSON = "{\"add\": [\"A\"]}";
		String policy_INT2_JSON = "{\"add\": [\"B\"]}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);
		MetadataParameterPolicy policy_3 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT2_JSON), null);

		MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);
		merged = merged.combineSubordinate(policy_3);

		assertEquals("{\"add\":[\"A\",\"B\"],\"superset_of\":[\"A\",\"B\"]}", merged.toJSONObject().toJSONString());

		assertEquals(Arrays.asList("A", "B"), merged.apply(Collections.emptyList()));
		assertEquals(Arrays.asList("C", "A", "B"), merged.apply(Collections.singletonList("C")));
		assertEquals(Arrays.asList("C", "D", "A", "B"), merged.apply(Arrays.asList("C", "D")));
	}


	public void testScenario_add_supersetOf() throws Exception {

		String policy_TA_JSON = "{\"add\": [\"A\"]}";
		String policy_INT_JSON = "{\"superset_of\": [\"A\",\"B\"]}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT_JSON), null);

		MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);

		assertEquals("{\"add\":[\"A\"],\"superset_of\":[\"A\",\"B\"]}", merged.toJSONObject().toJSONString());

		assertEquals(Arrays.asList("B", "A"), merged.apply(Collections.singletonList("B")));
		assertEquals(Arrays.asList("B", "C", "A"), merged.apply(Arrays.asList("B", "C")));

		try {
			merged.apply(Collections.emptyList());
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid some_param: Failed superset_of check", e.getMessage());
		}

		try {
			merged.apply(Collections.singletonList("C"));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid some_param: Failed superset_of check", e.getMessage());
		}
	}


	public void testScenario_supersetOf_add() throws Exception {

		String policy_TA_JSON = "{\"superset_of\": [\"A\",\"B\"]}";
		String policy_INT_JSON = "{\"add\": [\"A\"]}";

		MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
		MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT_JSON), null);

		MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);
		assertEquals("{\"add\":[\"A\"],\"superset_of\":[\"A\",\"B\"]}", merged.toJSONObject().toJSONString());

		assertEquals(Arrays.asList("B", "A"), merged.apply(Collections.singletonList("B")));
		assertEquals(Arrays.asList("B", "C", "A"), merged.apply(Arrays.asList("B", "C")));

		try {
			merged.apply(Collections.emptyList());
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid some_param: Failed superset_of check", e.getMessage());
		}

		try {
			merged.apply(Collections.singletonList("C"));
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Invalid some_param: Failed superset_of check", e.getMessage());
		}
	}
}
