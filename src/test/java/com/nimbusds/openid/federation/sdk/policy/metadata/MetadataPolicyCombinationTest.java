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

package com.nimbusds.openid.federation.sdk.policy.metadata;


import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


class MetadataPolicyCombinationTest {


        // https://openid.net/specs/openid-connect-federation-1_0.html#rfc.section.4.1.3.1
        @Test
        void example()
                throws Exception {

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


        @Test
        void scenarioAddAddSupersetOf()
                throws Exception {

                String policy_TA_JSON = "{\"add\": [\"A\"]}";
                String policy_INT1_JSON = "{\"add\": [\"B\"]}";
                String policy_INT2_JSON = "{\"superset_of\": [\"A\",\"B\"]}";

                MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
                MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);
                MetadataParameterPolicy policy_3 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT2_JSON), null);

                MetadataParameterPolicy merged = policy_1.combineSubordinate(policy_2);
                merged = merged.combineSubordinate(policy_3);

                assertEquals("{\"add\":[\"A\",\"B\"],\"superset_of\":[\"A\",\"B\"]}", merged.toJSONObject().toJSONString());
        }


        @Test
        void scenarioAddSupersetOfAdd()
                throws Exception {

                String policy_TA_JSON = "{\"add\": [\"A\"]}";
                String policy_INT1_JSON = "{\"superset_of\": [\"A\",\"B\"]}";
                String policy_INT2_JSON = "{\"add\": [\"B\"]}";

                MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
                MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT1_JSON), null);
                MetadataParameterPolicy policy_3 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT2_JSON), null);

                try {
                        policy_1.combineSubordinate(policy_2);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals(
                                "Illegal add / superset_of operator combination: " +
                                        "The values of add must be a superset of the values of superset_of",
                                e.getMessage());
                }
        }


        @Test
        void scenarioAddSupersetOf()
                throws Exception {

                String policy_TA_JSON = "{\"add\": [\"A\"]}";
                String policy_INT_JSON = "{\"superset_of\": [\"A\",\"B\"]}";

                MetadataParameterPolicy policy_1 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_TA_JSON), null);
                MetadataParameterPolicy policy_2 = MetadataParameterPolicy.parse("some_param", JSONObjectUtils.parse(policy_INT_JSON), null);

                try {
                        policy_1.combineSubordinate(policy_2);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals(
                                "Illegal add / superset_of operator combination: " +
                                        "The values of add must be a superset of the values of superset_of",
                                e.getMessage());
                }
        }


        @Test
        void scenarioSpecDevelopment20240301()
                throws Exception {

                Set<OperatorName> crit = null;

                String taMetadataPolicyJSON =
                        "{}";

                String taMetadataJSON =
                        "{" +
                                " \"foo\": [\"B\"]" +
                                "}";

                String intMetadataPolicyJSON =
                        "{" +
                                " \"foo\": {" +
                                "   \"add\": [\"A\"]," +
                                "   \"superset_of\": [\"A\", \"B\"]" +
                                " }" +
                                "}";

                String intMetadataJSON =
                        "";

                MetadataPolicy taMetadataPolicy = MetadataPolicy.parse(taMetadataPolicyJSON, crit);

                try {
                        MetadataPolicy.parse(intMetadataPolicyJSON, crit);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Illegal add / superset_of operator combination: " +
                                             "The values of add must be a superset of the values of superset_of", e.getMessage());
                }
        }
}
