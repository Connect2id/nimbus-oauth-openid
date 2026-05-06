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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard;

import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ConditionalCombination;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.*;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.Set;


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
                        StandardOperators.INSTANCE.processingOrder()
                );
        }


        public void testCreateForName() {

                for (OperatorName operatorName: StandardOperators.INSTANCE.processingOrder()) {
                        Operator operator = StandardOperators.INSTANCE.createForName(operatorName);
                        assertEquals(operatorName, operator.getOperatorName());
                }
        }


        public void testUnconditionalCombinations() {

                Set<Pair<OperatorName, OperatorName>> combinations = StandardOperators.INSTANCE.unconditionalCombinations();

                assertTrue(combinations.contains(new Pair<>(AddOperator.NAME, DefaultOperator.NAME)));

                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, AddOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, DefaultOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, OneOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, SubsetOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, SupersetOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, ValueOperator.NAME)));

                assertEquals(7, combinations.size());
        }


        public void testConditionalCombinations() {

                Set<ConditionalCombination> combinations = StandardOperators.INSTANCE.conditionalCombinations();

                assertTrue(combinations.contains(StandardOperators.Combination_Add_SubsetOf.INSTANCE));
                assertTrue(combinations.contains(StandardOperators.Combination_Add_SupersetOf.INSTANCE));

                assertTrue(combinations.contains(StandardOperators.Combination_Default_OneOf.INSTANCE));
                assertTrue(combinations.contains(StandardOperators.Combination_Default_SubsetOf.INSTANCE));
                assertTrue(combinations.contains(StandardOperators.Combination_Default_SupersetOf.INSTANCE));

                assertTrue(combinations.contains(StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE));

                assertEquals(6, combinations.size());
        }


        public void testCombination_Add_SubsetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(AddOperator.NAME, SubsetOfOperator.NAME),
                        StandardOperators.Combination_Add_SubsetOf.INSTANCE.getPair()
                );

                AddOperator add = AddOperator.create(Arrays.asList("support@example.com", "admin@example.com"));

                // pass
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("support@example.com", "admin@example.com", "webmaster@example.com"));
                StandardOperators.Combination_Add_SubsetOf.INSTANCE.ensureCombinationIsAllowed(add, subsetOf);
                StandardOperators.Combination_Add_SubsetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, add);

                // fail
                subsetOf = SubsetOfOperator.create(Collections.singletonList("support@example.com"));
                try {
                        StandardOperators.Combination_Add_SubsetOf.INSTANCE.ensureCombinationIsAllowed(add, subsetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of add must be a subset of the values of subset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Add_SubsetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, add);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of add must be a subset of the values of subset_of", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Add_SubsetOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        add,
                                        OneOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Add_SupersetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(AddOperator.NAME, SupersetOfOperator.NAME),
                        StandardOperators.Combination_Add_SupersetOf.INSTANCE.getPair()
                );

                AddOperator add = AddOperator.create(Arrays.asList("support@example.com", "admin@example.com"));

                // pass
                SupersetOfOperator supersetOf = SupersetOfOperator.create(Collections.singletonList("support@example.com"));
                StandardOperators.Combination_Add_SupersetOf.INSTANCE.ensureCombinationIsAllowed(add, supersetOf);
                StandardOperators.Combination_Add_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, add);

                // fail
                supersetOf = SupersetOfOperator.create(Collections.singletonList("webmaster@example.com"));
                try {
                        StandardOperators.Combination_Add_SupersetOf.INSTANCE.ensureCombinationIsAllowed(add, supersetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of add must be a superset of the values of superset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Add_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, add);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of add must be a superset of the values of superset_of", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Add_SupersetOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        add,
                                        OneOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Default_OneOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(DefaultOperator.NAME, OneOfOperator.NAME),
                        StandardOperators.Combination_Default_OneOf.INSTANCE.getPair()
                );

                DefaultOperator defaultOp = DefaultOperator.create("RS256");

                // pass
                OneOfOperator oneOf = OneOfOperator.create(Arrays.asList("RS256", "ES256"));
                StandardOperators.Combination_Default_OneOf.INSTANCE.ensureCombinationIsAllowed(defaultOp, oneOf);
                StandardOperators.Combination_Default_OneOf.INSTANCE.ensureCombinationIsAllowed(oneOf, defaultOp);

                // fail
                oneOf = OneOfOperator.create(Arrays.asList("PS256", "PS384", "PS512"));
                try {
                        StandardOperators.Combination_Default_OneOf.INSTANCE.ensureCombinationIsAllowed(defaultOp, oneOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value of default MUST be among the one_of values", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Default_OneOf.INSTANCE.ensureCombinationIsAllowed(oneOf, defaultOp);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value of default MUST be among the one_of values", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Default_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        defaultOp,
                                        SubsetOfOperator.create(Arrays.asList("RS256", "ES256"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Default_SubsetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(DefaultOperator.NAME, SubsetOfOperator.NAME),
                        StandardOperators.Combination_Default_SubsetOf.INSTANCE.getPair()
                );

                DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("RS256", "ES256"));

                // pass
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256"));
                StandardOperators.Combination_Default_SubsetOf.INSTANCE.ensureCombinationIsAllowed(defaultOp, subsetOf);
                StandardOperators.Combination_Default_SubsetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, defaultOp);

                // fail
                subsetOf = SubsetOfOperator.create(Collections.singletonList("RS256"));
                try {
                        StandardOperators.Combination_Default_SubsetOf.INSTANCE.ensureCombinationIsAllowed(defaultOp, subsetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of default MUST be subset of the values of subset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Default_SubsetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, defaultOp);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of default MUST be subset of the values of subset_of", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Default_SubsetOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        defaultOp,
                                        SupersetOfOperator.create(Arrays.asList("Rs256", "RS256"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Default_SupersetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(DefaultOperator.NAME, SupersetOfOperator.NAME),
                        StandardOperators.Combination_Default_SupersetOf.INSTANCE.getPair()
                );

                DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("RS256", "ES256"));

                // pass
                SupersetOfOperator supersetOf = SupersetOfOperator.create(Collections.singletonList("RS256"));
                StandardOperators.Combination_Default_SupersetOf.INSTANCE.ensureCombinationIsAllowed(defaultOp, supersetOf);
                StandardOperators.Combination_Default_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, defaultOp);

                // fail
                supersetOf = SupersetOfOperator.create(Collections.singletonList("PS256"));
                try {
                        StandardOperators.Combination_Default_SupersetOf.INSTANCE.ensureCombinationIsAllowed(defaultOp, supersetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of default MUST be a superset of the values of superset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Default_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, defaultOp);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of default MUST be a superset of the values of superset_of", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Default_SupersetOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        defaultOp,
                                        SubsetOfOperator.create(Arrays.asList("RS256", "ES256"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_SubsetOf_SupersetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(SubsetOfOperator.NAME, SupersetOfOperator.NAME),
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.getPair()
                );

                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("RS256", "ES256"));

                // pass
                SupersetOfOperator supersetOf = SupersetOfOperator.create(Arrays.asList("RS256", "ES256"));
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);

                supersetOf = SupersetOfOperator.create(Collections.singletonList("RS256"));
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);

                supersetOf = SupersetOfOperator.create(Collections.singletonList("ES256"));
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);

                // fail
                supersetOf = SupersetOfOperator.create(Collections.singletonList("PS256"));
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
                }

                supersetOf = SupersetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256"));
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of MUST be a superset of the values of superset_of", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        subsetOf,
                                        AddOperator.create(Arrays.asList("RS256", "ES256"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }
}
