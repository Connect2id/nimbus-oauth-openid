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

import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ConditionalCombination;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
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
                assertTrue(combinations.contains(new Pair<>(AddOperator.NAME, SupersetOfOperator.NAME)));

                assertTrue(combinations.contains(new Pair<>(DefaultOperator.NAME, AddOperator.NAME))); // duplicated
                assertTrue(combinations.contains(new Pair<>(DefaultOperator.NAME, OneOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(DefaultOperator.NAME, SubsetOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(DefaultOperator.NAME, SupersetOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(DefaultOperator.NAME, EssentialOperator.NAME)));

                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, AddOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, DefaultOperator.NAME))); // duplicated
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, OneOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, SubsetOfOperator.NAME)));
                assertTrue(combinations.contains(new Pair<>(EssentialOperator.NAME, SupersetOfOperator.NAME)));

                assertEquals(10, combinations.size());
        }


        public void testConditionalCombinations() {

                Set<ConditionalCombination> combinations = StandardOperators.INSTANCE.conditionalCombinations();

                // Combos "add" + "subset_of"
                assertTrue(combinations.contains(StandardOperators.Combination_Add_SubsetOf.INSTANCE));

                // Combos of "value"
                assertTrue(combinations.contains(StandardOperators.Combination_Value_Default.INSTANCE));
                assertTrue(combinations.contains(StandardOperators.Combination_Value_OneOf.INSTANCE));
                assertTrue(combinations.contains(StandardOperators.Combination_Value_SubsetOf.INSTANCE));
                assertTrue(combinations.contains(StandardOperators.Combination_Value_SupersetOf.INSTANCE));
                assertTrue(combinations.contains(StandardOperators.Combination_Value_Essential.INSTANCE));

                // Combo "subset_of" + "superset_of"
                assertTrue(combinations.contains(StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE));

                assertEquals(8, combinations.size());
        }


        public void testCombination_Value_Add()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ValueOperator.NAME, AddOperator.NAME),
                        StandardOperators.Combination_Value_Add.INSTANCE.getPair()
                );

                ValueOperator value = ValueOperator.create(Arrays.asList("support@example.com", "admin@example.com"));

                // pass
                AddOperator add = AddOperator.create(Arrays.asList("support@example.com", "admin@example.com"));
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, add);
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(add, value);

                add = AddOperator.create(Arrays.asList("admin@example.com", "support@example.com"));
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, add);
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(add, value);

                add = AddOperator.create(Collections.singletonList("admin@example.com"));
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, add);
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(add, value);

                add = AddOperator.create(Collections.singletonList("support@example.com"));
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, add);
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(add, value);

                add = AddOperator.create(Collections.emptyList());
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, add);
                StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(add, value);

                // fail
                try {
                        StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, AddOperator.create(Arrays.asList("x", "support@example.com", "admin@example.com")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of add", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, AddOperator.create(Arrays.asList("x", "admin@example.com")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of add", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, AddOperator.create(Arrays.asList("x", "y", "z")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of add", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_Add.INSTANCE.ensureCombinationIsAllowed(value, AddOperator.create(Collections.singletonList("x")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of add", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Value_Add.INSTANCE
                                .ensureCombinationIsAllowed(
                                        value,
                                        OneOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Value_Default()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ValueOperator.NAME, DefaultOperator.NAME),
                        StandardOperators.Combination_Value_Default.INSTANCE.getPair()
                );

                ValueOperator value = ValueOperator.create("RS256");

                // pass

                // matches value
                DefaultOperator defaultOp = DefaultOperator.create("RS256");
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(value, defaultOp);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(defaultOp, value);

                // same JSON type, doesn't match value
                defaultOp = DefaultOperator.create("ES256");
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(value, defaultOp);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(defaultOp, value);

                // different JSON type
                defaultOp = DefaultOperator.create(Arrays.asList("RS256", "ES256"));
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(value, defaultOp);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(defaultOp, value);

                defaultOp = DefaultOperator.create(Collections.singletonList("RS256"));
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(value, defaultOp);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(defaultOp, value);

                defaultOp = DefaultOperator.create(Collections.emptyList());
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(value, defaultOp);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(defaultOp, value);

                defaultOp = DefaultOperator.create(true);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(value, defaultOp);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(defaultOp, value);

                defaultOp = DefaultOperator.create(1000L);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(value, defaultOp);
                StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(defaultOp, value);

                // fail
                try {
                        StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(ValueOperator.create(null), DefaultOperator.create("EdDSA"));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be non-null", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(ValueOperator.create(null), DefaultOperator.create(Arrays.asList("RS256", "ES256")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be non-null", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(ValueOperator.create(null), DefaultOperator.create(1000L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be non-null", e.getMessage());
                }
                try {
                        StandardOperators.Combination_Value_Default.INSTANCE.ensureCombinationIsAllowed(ValueOperator.create(null), DefaultOperator.create(true));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be non-null", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Value_Add.INSTANCE
                                .ensureCombinationIsAllowed(
                                        value,
                                        OneOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Value_OneOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ValueOperator.NAME, OneOfOperator.NAME),
                        StandardOperators.Combination_Value_OneOf.INSTANCE.getPair()
                );

                ValueOperator value = ValueOperator.create("ES256");

                // pass
                OneOfOperator oneOf = OneOfOperator.create(Arrays.asList("RS256", "PS256", "ES256"));
                StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(value, oneOf);
                StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(oneOf, value);

                oneOf = OneOfOperator.create(Arrays.asList("PS256", "ES256"));
                StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(value, oneOf);
                StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(oneOf, value);

                oneOf = OneOfOperator.create(Collections.singletonList("ES256"));
                StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(value, oneOf);
                StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(oneOf, value);

                // fail
                try {
                        StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(value, OneOfOperator.create(Arrays.asList("X", "Y", "Z")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be among the one_of values", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(value, OneOfOperator.create(Collections.singletonList("X")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be among the one_of values", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_OneOf.INSTANCE.ensureCombinationIsAllowed(value, OneOfOperator.create(Collections.emptyList()));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be among the one_of values", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Value_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        value,
                                        SubsetOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Value_SubsetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ValueOperator.NAME, SubsetOfOperator.NAME),
                        StandardOperators.Combination_Value_SubsetOf.INSTANCE.getPair()
                );

                ValueOperator value = ValueOperator.create(Arrays.asList("authorization_code", "refresh_token"));

                // pass
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("authorization_code", "refresh_token"));
                StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(value, subsetOf);
                StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, value);

                subsetOf = SubsetOfOperator.create(Arrays.asList("refresh_token", "authorization_code"));
                StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(value, subsetOf);
                StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, value);

                subsetOf = SubsetOfOperator.create(Arrays.asList("authorization_code", "refresh_token", "client_credentials"));
                StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(value, subsetOf);
                StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, value);

                // fail
                try {
                        StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(value, SubsetOfOperator.create(Arrays.asList("X", "Y", "Z")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of subset_of", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(value, SubsetOfOperator.create(Arrays.asList("authorization_code", "client_credentials")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of subset_of", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(value, SubsetOfOperator.create(Collections.singletonList("authorization_code")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of subset_of", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_SubsetOf.INSTANCE.ensureCombinationIsAllowed(value, SubsetOfOperator.create(Collections.emptyList()));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a subset of the values of subset_of", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Value_SubsetOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        value,
                                        SupersetOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Value_SupersetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ValueOperator.NAME, SupersetOfOperator.NAME),
                        StandardOperators.Combination_Value_SupersetOf.INSTANCE.getPair()
                );

                ValueOperator value = ValueOperator.create(Arrays.asList("authorization_code", "refresh_token"));

                // pass
                SupersetOfOperator supersetOf = SupersetOfOperator.create(Arrays.asList("authorization_code", "refresh_token"));
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, supersetOf);
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, value);

                supersetOf = SupersetOfOperator.create(Arrays.asList("refresh_token", "authorization_code"));
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, supersetOf);
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, value);

                supersetOf = SupersetOfOperator.create(Collections.singletonList("authorization_code"));
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, supersetOf);
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, value);

                supersetOf = SupersetOfOperator.create(Collections.singletonList("refresh_token"));
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, supersetOf);
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, value);

                // The empty set is a superset of every set
                StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, SupersetOfOperator.create(Collections.emptyList()));

                // fail
                try {
                        StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, SupersetOfOperator.create(Arrays.asList("authorization_code", "refresh_token", "client_credentials")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a superset of the values of superset_of", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, SupersetOfOperator.create(Arrays.asList("authorization_code", "client_credentials")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a superset of the values of superset_of", e.getMessage());
                }

                try {
                        StandardOperators.Combination_Value_SupersetOf.INSTANCE.ensureCombinationIsAllowed(value, SupersetOfOperator.create(Collections.singletonList("client_credentials")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be a superset of the values of superset_of", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Value_SupersetOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        value,
                                        OneOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Value_Essential()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ValueOperator.NAME, EssentialOperator.NAME),
                        StandardOperators.Combination_Value_Essential.INSTANCE.getPair()
                );

                // Non-null value
                ValueOperator value = ValueOperator.create("RS256");

                // pass
                EssentialOperator essential = EssentialOperator.create(true);
                StandardOperators.Combination_Value_Essential.INSTANCE.ensureCombinationIsAllowed(value, essential);
                StandardOperators.Combination_Value_Essential.INSTANCE.ensureCombinationIsAllowed(essential, value);

                essential = EssentialOperator.create(false);
                StandardOperators.Combination_Value_Essential.INSTANCE.ensureCombinationIsAllowed(value, essential);
                StandardOperators.Combination_Value_Essential.INSTANCE.ensureCombinationIsAllowed(essential, value);

                // Null value
                ValueOperator nullValue = ValueOperator.create(null);

                essential = EssentialOperator.create(false);
                StandardOperators.Combination_Value_Essential.INSTANCE.ensureCombinationIsAllowed(nullValue, essential);
                StandardOperators.Combination_Value_Essential.INSTANCE.ensureCombinationIsAllowed(essential, nullValue);

                // fail
                try {
                        StandardOperators.Combination_Value_Essential.INSTANCE.ensureCombinationIsAllowed(nullValue, EssentialOperator.create(true));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value must be non-null when essential is true", e.getMessage());
                }

                // unsupported
                try {
                        StandardOperators.Combination_Value_Essential.INSTANCE
                                .ensureCombinationIsAllowed(
                                        value,
                                        OneOfOperator.create(Arrays.asList("A", "B"))
                                );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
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

                subsetOf = SubsetOfOperator.create(Arrays.asList("support@example.com", "admin@example.com"));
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

                try {
                        StandardOperators.Combination_Add_SubsetOf.INSTANCE.ensureCombinationIsAllowed(add, SubsetOfOperator.create(Collections.emptyList()));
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

                supersetOf = SupersetOfOperator.create(Collections.emptyList());
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);

                // fail
                supersetOf = SupersetOfOperator.create(Collections.singletonList("PS256"));
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of must be a superset of the values of superset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of must be a superset of the values of superset_of", e.getMessage());
                }

                supersetOf = SupersetOfOperator.create(Arrays.asList("RS256", "ES256", "PS256"));
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(subsetOf, supersetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of must be a superset of the values of superset_of", e.getMessage());
                }
                try {
                        StandardOperators.Combination_SubsetOf_SupersetOf.INSTANCE.ensureCombinationIsAllowed(supersetOf, subsetOf);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of subset_of must be a superset of the values of superset_of", e.getMessage());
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
