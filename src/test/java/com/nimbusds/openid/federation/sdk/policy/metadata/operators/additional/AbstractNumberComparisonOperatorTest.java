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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional;

import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.GTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.LTEOperator;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class AbstractNumberComparisonOperatorTest {


	@Test
	void isGreaterThanOrEqual() {

                assertTrue(GTEOperator.isGreaterThanOrEqual(100L, 10L));
                assertTrue(GTEOperator.isGreaterThanOrEqual(100L, 100L));

                assertTrue(GTEOperator.isGreaterThanOrEqual(100L, 10));
                assertTrue(GTEOperator.isGreaterThanOrEqual(100L, 100));

                assertTrue(GTEOperator.isGreaterThanOrEqual(100L, 10.0));
                assertTrue(GTEOperator.isGreaterThanOrEqual(100L, 100.0));
        }


	@Test
	void isLessThanOrEqual() {

                assertTrue(LTEOperator.isLessThanOrEqual(10L, 100L));
                assertTrue(LTEOperator.isLessThanOrEqual(10L, 1000L));

                assertTrue(LTEOperator.isLessThanOrEqual(10L, 100));
                assertTrue(LTEOperator.isLessThanOrEqual(10L, 1000));

                assertTrue(LTEOperator.isLessThanOrEqual(10L, 100.0));
                assertTrue(LTEOperator.isLessThanOrEqual(10L, 1000.0));
        }
}
