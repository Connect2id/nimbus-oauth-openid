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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.*;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;

public class MetadataPolicyProcessingTest extends TestCase {


        public void testOrder_default_subsetOf()
                throws PolicyViolationException {

                DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("code", "code id_token"));
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("code", "code id_token"));

                List<?> grantTypes = Collections.singletonList("id_token");

                for (Operator operator: Arrays.asList(defaultOp, subsetOf)) {
                        grantTypes = (List<?>) operator.apply(grantTypes);
                }

                assertEquals(Collections.emptyList(), grantTypes);
        }


        public void testOrder_subsetOf_default()
                throws PolicyViolationException {

                DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("code", "code id_token"));
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("code", "code id_token"));

                List<?> grantTypes = Collections.singletonList("id_token");

                for (Operator operator: Arrays.asList(subsetOf, defaultOp)) {
                        grantTypes = (List<?>) operator.apply(grantTypes);
                }

                assertEquals(Collections.emptyList(), grantTypes);
        }


        public void testOrder_default_subsetOf_withMerge()
                throws ParseException, PolicyViolationException {

                String federationRpPolicyJSON =
                        "{" +
                        "  \"grant_types\": {" +
                        "    \"subset_of\": [\"code\", \"refresh_token\"]," +
                        "    \"default\": [\"code\", \"refresh_token\"]" +
                        "  }" +
                        "}";
                
                String orgRpPolicyJSON =
                        "{" +
                        "  \"grant_types\": {" +
                        "    \"subset_of\": [\"implicit\"]" +
                        "  }" +
                        "}";

                Set<OperatorName> crit = null;
                
                MetadataPolicy federationPolicy = MetadataPolicy.parse(federationRpPolicyJSON, crit);
                MetadataPolicy orgPolicy = MetadataPolicy.parse(orgRpPolicyJSON, crit);

                MetadataPolicy mergedPolicy = federationPolicy.mergeSubordinate(orgPolicy);

                String mergedPolicyJSON =
                        "{" +
                                "  \"grant_types\": {" +
                                "    \"default\": [\"code\", \"refresh_token\"]," +
                                "    \"subset_of\": []" +
                                "  }" +
                                "}";

                assertEquals(JSONObjectUtils.parse(mergedPolicyJSON), mergedPolicy.toJSONObject());
        }


        public void testOrder_subsetOf_default_withMerge()
                throws ParseException, PolicyViolationException {

                String federationRpPolicyJSON =
                        "{" +
                        "  \"grant_types\": {" +
                        "    \"subset_of\": [\"code\", \"refresh_token\"]," +
                        "    \"default\": [\"code\", \"refresh_token\"]" +
                        "  }" +
                        "}";

                String orgRpPolicyJSON =
                        "{" +
                        "  \"grant_types\": {" +
                        "    \"subset_of\": [\"implicit\"]" +
                        "  }" +
                        "}";

                OperatorSchema rolandOrder = new StandardOperators() {
                        @Override
                        public List<OperatorName> processingOrder() {
                                return Collections.unmodifiableList(
                                        Arrays.asList(
                                                ValueOperator.NAME,
                                                AddOperator.NAME,
                                                OneOfOperator.NAME,
                                                SubsetOfOperator.NAME,
                                                SupersetOfOperator.NAME,
                                                DefaultOperator.NAME, // <-- default moved second last
                                                EssentialOperator.NAME
                                        ));
                        }
                };

                Set<OperatorName> crit = null;

                MetadataPolicy federationPolicy = MetadataPolicy.parse(federationRpPolicyJSON, crit, rolandOrder);
                MetadataPolicy orgPolicy = MetadataPolicy.parse(orgRpPolicyJSON, crit, rolandOrder);

                MetadataPolicy mergedPolicy = federationPolicy.mergeSubordinate(orgPolicy);

                String mergedPolicyJSON =
                        "{" +
                        "  \"grant_types\": {" +
                        "    \"default\": [\"code\", \"refresh_token\"]," +
                        "    \"subset_of\": []" +
                        "  }" +
                        "}";

                assertEquals(JSONObjectUtils.parse(mergedPolicyJSON), mergedPolicy.toJSONObject());
        }
}
