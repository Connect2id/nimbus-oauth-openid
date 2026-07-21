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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators;

import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ConditionalCombination;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;

class ConditionalCombinationTest {


        static class CombinationAB extends ConditionalCombination {


                CombinationAB() {
                        super(new OperatorName("a"), new OperatorName("b"));
                }

                @Override
                public void ensureCombinationIsAllowed(Operator o1, Operator o2)
                        throws PolicyViolationException {
                        // pass
                }
        }


        static class CombinationAC extends ConditionalCombination {


                CombinationAC() {
                        super(new OperatorName("a"), new OperatorName("c"));
                }

                @Override
                public void ensureCombinationIsAllowed(Operator o1, Operator o2)
                        throws PolicyViolationException {
                        // pass
                }
        }


	@Test
	void equality() {

                assertEquals(new CombinationAB(), new CombinationAB());
                assertEquals(new CombinationAB().hashCode(), new CombinationAB().hashCode());
        }


	@Test
	void inequality() {

                assertNotSame(new CombinationAB(), new CombinationAC());
                assertNotSame(new CombinationAB().hashCode(), new CombinationAC().hashCode());
        }


	@Test
	void staticGet() {

                CombinationAB ab = new CombinationAB();
                CombinationAC ac = new CombinationAC();

                Set<ConditionalCombination> set = new HashSet<>(Arrays.asList(ab, ac));

                ConditionalCombination found = ConditionalCombination.get(new Pair<>(new OperatorName("a"), new OperatorName("b")), set);
                assertEquals(ab, found);

                assertNull(ConditionalCombination.get(new Pair<>(new OperatorName("a"), new OperatorName("xxx")), set));
        }
}
