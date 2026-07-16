/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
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

import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.AdditionalOperators;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.GTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.LTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.*;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;

public class AdditionalOperatorsTest extends TestCase {


        public void testProcessingOrder() {

                assertEquals(ValueOperator.NAME,      AdditionalOperators.INSTANCE.processingOrder().get(0));
                assertEquals(AddOperator.NAME,        AdditionalOperators.INSTANCE.processingOrder().get(1));
                assertEquals(DefaultOperator.NAME,    AdditionalOperators.INSTANCE.processingOrder().get(2));
                assertEquals(OneOfOperator.NAME,      AdditionalOperators.INSTANCE.processingOrder().get(3));
                assertEquals(GTEOperator.NAME,        AdditionalOperators.INSTANCE.processingOrder().get(4));
                assertEquals(LTEOperator.NAME,        AdditionalOperators.INSTANCE.processingOrder().get(5));
                assertEquals(SubsetOfOperator.NAME,   AdditionalOperators.INSTANCE.processingOrder().get(6));
                assertEquals(SupersetOfOperator.NAME, AdditionalOperators.INSTANCE.processingOrder().get(7));
                assertEquals(ExceptOperator.NAME,     AdditionalOperators.INSTANCE.processingOrder().get(8));
                assertEquals(EssentialOperator.NAME,  AdditionalOperators.INSTANCE.processingOrder().get(9));

                assertEquals(10, AdditionalOperators.INSTANCE.processingOrder().size());
        }


        public void testCreateForName() {

                // Std operators
                for (OperatorName name: StandardOperators.INSTANCE.processingOrder()) {
                        assertEquals(name, AdditionalOperators.INSTANCE.createForName(name).getOperatorName());
                }

                assertEquals(GTEOperator.NAME, AdditionalOperators.INSTANCE.createForName(GTEOperator.NAME).getOperatorName());
                assertEquals(LTEOperator.NAME, AdditionalOperators.INSTANCE.createForName(LTEOperator.NAME).getOperatorName());
                assertEquals(ExceptOperator.NAME, AdditionalOperators.INSTANCE.createForName(ExceptOperator.NAME).getOperatorName());

                assertNull(AdditionalOperators.INSTANCE.createForName(new OperatorName("xxx")));
        }


        public void testUnconditionalCombinations() {

                assertTrue(AdditionalOperators.INSTANCE.unconditionalCombinations().contains(
                        new Pair<>(EssentialOperator.NAME, GTEOperator.NAME)));

                assertTrue(AdditionalOperators.INSTANCE.unconditionalCombinations().contains(
                        new Pair<>(EssentialOperator.NAME, LTEOperator.NAME)));

                assertTrue(AdditionalOperators.INSTANCE.unconditionalCombinations().contains(
                        new Pair<>(DefaultOperator.NAME, ExceptOperator.NAME)));

                assertTrue(AdditionalOperators.INSTANCE.unconditionalCombinations().contains(
                        new Pair<>(OneOfOperator.NAME, ExceptOperator.NAME)));

                assertTrue(AdditionalOperators.INSTANCE.unconditionalCombinations().contains(
                        new Pair<>(SubsetOfOperator.NAME, ExceptOperator.NAME)));

                assertTrue(AdditionalOperators.INSTANCE.unconditionalCombinations().contains(
                        new Pair<>(EssentialOperator.NAME, ExceptOperator.NAME)));

                assertTrue(AdditionalOperators.INSTANCE.unconditionalCombinations().containsAll(
                        StandardOperators.INSTANCE.unconditionalCombinations()));

                assertEquals(
                        2 + 4 + StandardOperators.INSTANCE.unconditionalCombinations().size(),
                        AdditionalOperators.INSTANCE.unconditionalCombinations().size()
                );
        }


        public void testConditionalCombinations() {

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_Default_GTE.INSTANCE));

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_Default_LTE.INSTANCE));

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_GTE_LTE.INSTANCE));

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_GTE_OneOf.INSTANCE));

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_LTE_OneOf.INSTANCE));

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_Except_Value.INSTANCE));

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_Except_Add.INSTANCE));

                assertTrue(AdditionalOperators.INSTANCE.conditionalCombinations().contains(
                        AdditionalOperators.Combination_Except_SupersetOf.INSTANCE));

                assertEquals(
                        5 + 3 + StandardOperators.INSTANCE.conditionalCombinations().size(),
                        AdditionalOperators.INSTANCE.conditionalCombinations().size()
                );
        }


        public void testCombination_Default_GTE()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(DefaultOperator.NAME, GTEOperator.NAME),
                        AdditionalOperators.Combination_Default_GTE.INSTANCE.getPair()
                );

                AdditionalOperators.Combination_Default_GTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                DefaultOperator.create(600L),
                                GTEOperator.create(600L));
                AdditionalOperators.Combination_Default_GTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                GTEOperator.create(600L),
                                DefaultOperator.create(600L));

                AdditionalOperators.Combination_Default_GTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                DefaultOperator.create(3600L),
                                GTEOperator.create(600L));
                AdditionalOperators.Combination_Default_GTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                GTEOperator.create(600L),
                                DefaultOperator.create(3600L));

                try {
                        AdditionalOperators.Combination_Default_GTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        DefaultOperator.create(599L),
                                        GTEOperator.create(600L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value of default must be greater than or equal to the value of gte", e.getMessage());
                }
                try {
                        AdditionalOperators.Combination_Default_GTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        GTEOperator.create(600L),
                                        DefaultOperator.create(599L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value of default must be greater than or equal to the value of gte", e.getMessage());
                }

                try {
                        AdditionalOperators.Combination_Default_GTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        GTEOperator.create(600L),
                                        ValueOperator.create(600L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Default_LTE()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(DefaultOperator.NAME, LTEOperator.NAME),
                        AdditionalOperators.Combination_Default_LTE.INSTANCE.getPair()
                );

                AdditionalOperators.Combination_Default_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                DefaultOperator.create(600L),
                                LTEOperator.create(3600L));
                AdditionalOperators.Combination_Default_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                LTEOperator.create(3600L),
                                DefaultOperator.create(600L));

                AdditionalOperators.Combination_Default_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                DefaultOperator.create(3600L),
                                LTEOperator.create(3600L));
                AdditionalOperators.Combination_Default_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                LTEOperator.create(3600L),
                                DefaultOperator.create(3600L));

                try {
                        AdditionalOperators.Combination_Default_LTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        DefaultOperator.create(3601L),
                                        LTEOperator.create(3600L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value of default must be less than or equal to the value of lte", e.getMessage());
                }
                try {
                        AdditionalOperators.Combination_Default_LTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        LTEOperator.create(3600L),
                                        DefaultOperator.create(3601L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The value of default must be less than or equal to the value of lte", e.getMessage());
                }


                try {
                        AdditionalOperators.Combination_Default_LTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        LTEOperator.create(3600L),
                                        ValueOperator.create(600L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_GTE_LTE()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(GTEOperator.NAME, LTEOperator.NAME),
                        AdditionalOperators.Combination_GTE_LTE.INSTANCE.getPair()
                );

                AdditionalOperators.Combination_GTE_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                GTEOperator.create(600L),
                                LTEOperator.create(3600));
                AdditionalOperators.Combination_GTE_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                LTEOperator.create(3600),
                                GTEOperator.create(600L));

                AdditionalOperators.Combination_GTE_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                GTEOperator.create(600L),
                                LTEOperator.create(600));
                AdditionalOperators.Combination_GTE_LTE.INSTANCE
                        .ensureCombinationIsAllowed(
                                LTEOperator.create(600),
                                GTEOperator.create(600L));

                try {
                        AdditionalOperators.Combination_GTE_LTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        GTEOperator.create(601L),
                                        LTEOperator.create(600));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of both gte and lte must be satisfiable", e.getMessage());
                }
                try {
                        AdditionalOperators.Combination_GTE_LTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        LTEOperator.create(600),
                                        GTEOperator.create(601L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of both gte and lte must be satisfiable", e.getMessage());
                }

                try {
                        AdditionalOperators.Combination_GTE_LTE.INSTANCE
                                .ensureCombinationIsAllowed(
                                        GTEOperator.create(600L),
                                        DefaultOperator.create(600));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_GTE_OneOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(GTEOperator.NAME, OneOfOperator.NAME),
                        AdditionalOperators.Combination_GTE_OneOf.INSTANCE.getPair()
                );

                AdditionalOperators.Combination_GTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                GTEOperator.create(600L),
                                OneOfOperator.create(Arrays.asList(600L, 1800L, 3600L)));
                AdditionalOperators.Combination_GTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                OneOfOperator.create(Arrays.asList(600L, 1800L, 3600L)),
                                GTEOperator.create(600L));

                AdditionalOperators.Combination_GTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                GTEOperator.create(600L),
                                OneOfOperator.create(Arrays.asList(600, 1800, 3600)));
                AdditionalOperators.Combination_GTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                OneOfOperator.create(Arrays.asList(600, 1800, 3600)),
                                GTEOperator.create(600L));

                try {
                        AdditionalOperators.Combination_GTE_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        GTEOperator.create(600L),
                                        OneOfOperator.create(Arrays.asList(599, 1800, 3600)));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The one_of values must be greater than or equal to the gte value", e.getMessage());
                }
                try {
                        AdditionalOperators.Combination_GTE_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        OneOfOperator.create(Arrays.asList(599, 1800, 3600)),
                                        GTEOperator.create(600L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The one_of values must be greater than or equal to the gte value", e.getMessage());
                }

                try {
                        AdditionalOperators.Combination_GTE_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        GTEOperator.create(600L),
                                        DefaultOperator.create(600));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_LTE_OneOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(LTEOperator.NAME, OneOfOperator.NAME),
                        AdditionalOperators.Combination_LTE_OneOf.INSTANCE.getPair()
                );

                AdditionalOperators.Combination_LTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                LTEOperator.create(3600L),
                                OneOfOperator.create(Arrays.asList(600L, 1800L, 3600L)));
                AdditionalOperators.Combination_LTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                OneOfOperator.create(Arrays.asList(600L, 1800L, 3600L)),
                                LTEOperator.create(3600L));

                AdditionalOperators.Combination_LTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                LTEOperator.create(3600L),
                                OneOfOperator.create(Arrays.asList(600, 1800, 3600)));
                AdditionalOperators.Combination_LTE_OneOf.INSTANCE
                        .ensureCombinationIsAllowed(
                                OneOfOperator.create(Arrays.asList(600, 1800, 3600)),
                                LTEOperator.create(3600L));

                try {
                        AdditionalOperators.Combination_LTE_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        LTEOperator.create(3600L),
                                        OneOfOperator.create(Arrays.asList(600, 1800, 3601)));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The one_of values must be less than or equal to the lte value", e.getMessage());
                }
                try {
                        AdditionalOperators.Combination_LTE_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        OneOfOperator.create(Arrays.asList(599, 1800, 3601)),
                                        LTEOperator.create(600L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The one_of values must be less than or equal to the lte value", e.getMessage());
                }

                try {
                        AdditionalOperators.Combination_LTE_OneOf.INSTANCE
                                .ensureCombinationIsAllowed(
                                        LTEOperator.create(600L),
                                        DefaultOperator.create(600));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unexpected operators", e.getMessage());
                }
        }


        public void testCombination_Except_Value()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ExceptOperator.NAME, ValueOperator.NAME),
                        AdditionalOperators.Combination_Except_Value.INSTANCE.getPair()
                );

                // value configured with string
                AdditionalOperators.Combination_Except_Value.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Collections.singletonList("RS256")),
                        ValueOperator.create("ES256")
                );

                try {
                        AdditionalOperators.Combination_Except_Value.INSTANCE.ensureCombinationIsAllowed(
                                ExceptOperator.create(Collections.singletonList("RS256")),
                                ValueOperator.create("RS256")
                        );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of except must not match value operator", e.getMessage());
                }

                // value configured with JSON array
                AdditionalOperators.Combination_Except_Value.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Collections.singletonList("implicit")),
                        ValueOperator.create(Arrays.asList("authorization_code", "refresh_token"))
                );

                try {
                        AdditionalOperators.Combination_Except_Value.INSTANCE.ensureCombinationIsAllowed(
                                ExceptOperator.create(Collections.singletonList("implicit")),
                                ValueOperator.create(Arrays.asList("authorization_code", "implicit"))
                        );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of except must not match value operator items", e.getMessage());
                }
        }


        public void testCombination_Except_Add()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ExceptOperator.NAME, AddOperator.NAME),
                        AdditionalOperators.Combination_Except_Add.INSTANCE.getPair()
                );

                AdditionalOperators.Combination_Except_Add.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Collections.singletonList("implicit")),
                        AddOperator.create(Collections.singletonList("refresh_token"))
                );

                AdditionalOperators.Combination_Except_Add.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Collections.singletonList("implicit")),
                        AddOperator.create(Arrays.asList("authorization_code", "refresh_token"))
                );

                AdditionalOperators.Combination_Except_Add.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Arrays.asList("implicit", "client_credentials")),
                        AddOperator.create(Arrays.asList("authorization_code", "refresh_token"))
                );

                try {
                        AdditionalOperators.Combination_Except_Add.INSTANCE.ensureCombinationIsAllowed(
                                ExceptOperator.create(Collections.singletonList("refresh_token")),
                                AddOperator.create(Collections.singletonList("refresh_token"))
                        );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of except must not match values of add", e.getMessage());
                }
        }


        public void testCombination_Except_SupersetOf()
                throws PolicyViolationException {

                assertEquals(
                        new Pair<>(ExceptOperator.NAME, SupersetOfOperator.NAME),
                        AdditionalOperators.Combination_Except_SupersetOf.INSTANCE.getPair()
                );

                AdditionalOperators.Combination_Except_SupersetOf.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Collections.singletonList("implicit")),
                        SupersetOfOperator.create(Collections.singletonList("authorization_code"))
                );

                AdditionalOperators.Combination_Except_SupersetOf.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Collections.singletonList("implicit")),
                        SupersetOfOperator.create(Arrays.asList("authorization_code", "refresh_token"))
                );

                AdditionalOperators.Combination_Except_SupersetOf.INSTANCE.ensureCombinationIsAllowed(
                        ExceptOperator.create(Arrays.asList("implicit", "client_credentials")),
                        SupersetOfOperator.create(Arrays.asList("authorization_code", "refresh_token"))
                );

                try {
                        AdditionalOperators.Combination_Except_SupersetOf.INSTANCE.ensureCombinationIsAllowed(
                                ExceptOperator.create(Collections.singletonList("refresh_token")),
                                SupersetOfOperator.create(Collections.singletonList("refresh_token"))
                        );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of except must not match values of superset_of", e.getMessage());
                }

                try {
                        AdditionalOperators.Combination_Except_SupersetOf.INSTANCE.ensureCombinationIsAllowed(
                                ExceptOperator.create(Arrays.asList("refresh_token", "client_credentials")),
                                SupersetOfOperator.create(Arrays.asList("implicit", "refresh_token"))
                        );
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("The values of except must not match values of superset_of", e.getMessage());
                }
        }
}
