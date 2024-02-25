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

import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.DefaultOperator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.SubsetOfOperator;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class MetadataPolicyProcessingTest extends TestCase {


        public void testOrder_default_subsetOf()
                throws PolicyViolationException {

                DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("code", "code id_token"));
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("code", "code id_token"));

                List<?> grantTypes = Collections.singletonList("id_token");

                for (Operator operator: Arrays.asList(defaultOp, subsetOf)) {
                        grantTypes = (List<?>) operator.apply(grantTypes);
                }

                assertNull("Metadata parameter is removed", grantTypes);
        }


        public void testOrder_subsetOf_default()
                throws PolicyViolationException {

                DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("code", "code id_token"));
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("code", "code id_token"));

                List<?> grantTypes = Collections.singletonList("id_token");

                for (Operator operator: Arrays.asList(subsetOf, defaultOp)) {
                        grantTypes = (List<?>) operator.apply(grantTypes);
                }

                assertEquals(Arrays.asList("code", "code id_token"), grantTypes);
        }


        public void testOrder_subsetOf_default_withMerge() {


        }
}
