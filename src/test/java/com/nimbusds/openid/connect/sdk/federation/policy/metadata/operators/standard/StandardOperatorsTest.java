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

import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorFactory;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import junit.framework.TestCase;

import java.util.Arrays;


public class StandardOperatorsTest extends TestCase {


        public void testProcessingOrder() {

                assertEquals(
                        Arrays.asList(
                                new OperatorName("value"),
                                new OperatorName("add"),
                                new OperatorName("default"),
                                new OperatorName("one_of"),
                                new OperatorName("subset_of"),
                                new OperatorName("superset_of"),
                                new OperatorName("essential")
                                ),
                        StandardOperators.NAMES_IN_PROCESSING_ORDER
                );

                assertEquals(StandardOperators.NAMES_IN_PROCESSING_ORDER, new StandardOperators().processingOrder());
        }


        public void testCreateForName() {

                OperatorFactory factory = new StandardOperators();

                for (OperatorName operatorName: StandardOperators.NAMES_IN_PROCESSING_ORDER) {

                        Operator operator = factory.createForName(operatorName);

                        assertEquals(operatorName, operator.getOperatorName());
                }
        }
}
