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

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONUtils;
import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ConditionalCombination;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.*;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * Standard + additional policy operators schema.
 *
 * <p>Supports all {@link StandardOperators standard OpenID Fedederation 1.0
 * policy opearators} plus the following additional ones:
 *
 * <ul>
 *     <li>{@link GTEOperator gte} (greater-than-or-equal)
 *     <li>{@link LTEOperator lte} (less-than-or-equal)
 *     <li>{@link ExceptOperator except}
 * </ul>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.2.
 *     <li>Except Metadata Policy Operator for OpenID Federation 1.0 - draft 00
 * </ul>
 */
public class AdditionalOperators extends StandardOperators {


        /**
         * An instance of this class.
         */
        public static AdditionalOperators INSTANCE = new AdditionalOperators();


        /**
         * The operator names, in the order they must be processed.
         */
        private static final List<OperatorName> NAMES_IN_PROCESSING_ORDER =
                Collections.unmodifiableList(
                        Arrays.asList(
                                ValueOperator.NAME,
                                AddOperator.NAME,
                                DefaultOperator.NAME,
                                OneOfOperator.NAME,
                                GTEOperator.NAME, // <-- gte
                                LTEOperator.NAME, // <-- lte
                                SubsetOfOperator.NAME,
                                SupersetOfOperator.NAME,
                                ExceptOperator.NAME, // <-- except
                                EssentialOperator.NAME));


        @Override
        public List<OperatorName> processingOrder() {
                return NAMES_IN_PROCESSING_ORDER;
        }


        @Override
        public Operator createForName(final OperatorName name) {
                Operator operator = super.createForName(name);
                if (operator != null) {
                        return operator;
                } else if (GTEOperator.NAME.equals(name)) {
                        return new GTEOperator();
                } else if (LTEOperator.NAME.equals(name)) {
                        return new LTEOperator();
                } else if (ExceptOperator.NAME.equals(name)) {
                        return new ExceptOperator();
                } else {
                        return null;
                }
        }


        @Override
        public Set<Pair<OperatorName, OperatorName>> unconditionalCombinations() {

                Set<Pair<OperatorName, OperatorName>> combinations = new HashSet<>(super.unconditionalCombinations());

                // gte
                combinations.add(new Pair<>(EssentialOperator.NAME, GTEOperator.NAME));

                // lte
                combinations.add(new Pair<>(EssentialOperator.NAME, LTEOperator.NAME));

                // except
                combinations.add(new Pair<>(DefaultOperator.NAME, ExceptOperator.NAME));
                combinations.add(new Pair<>(OneOfOperator.NAME, ExceptOperator.NAME));
                combinations.add(new Pair<>(SubsetOfOperator.NAME, ExceptOperator.NAME));
                combinations.add(new Pair<>(EssentialOperator.NAME, ExceptOperator.NAME));

                return Collections.unmodifiableSet(combinations);
        }


        /**
         * Conditional {@code default} / {@code gte} operator combination.
         */
        static class Combination_Default_GTE extends ConditionalCombination {


                public static final ConditionalCombination INSTANCE = new Combination_Default_GTE();


                private Combination_Default_GTE() {
                        super(DefaultOperator.NAME, GTEOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        DefaultOperator defaultOp = Utils.getOperatorByType(o1, o2, DefaultOperator.class);
                        Number defaultValue;
                        try {
                                defaultValue = JSONUtils.toNumber(defaultOp.getConfiguredValue());
                        } catch (ParseException e) {
                                throw new PolicyViolationException("Unsupported default value", e);
                        }
                        GTEOperator gte = Utils.getOperatorByType(o1, o2, GTEOperator.class);
                        // The value of "default" must be greater than or equal than to value of "gte"
                        if (AbstractNumberComparisonOperator.isGreaterThanOrEqual(defaultValue, gte.getConfiguredNumber())) {
                                return;
                        }
                        throw new PolicyViolationException("The value of default must be greater than or equal to the value of gte");
                }
        }


        /**
         * Conditional {@code default} / {@code lte} operator combination.
         */
        static class Combination_Default_LTE extends ConditionalCombination {


                public static final ConditionalCombination INSTANCE = new Combination_Default_LTE();


                private Combination_Default_LTE() {
                        super(DefaultOperator.NAME, LTEOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        DefaultOperator defaultOp = Utils.getOperatorByType(o1, o2, DefaultOperator.class);
                        Number defaultValue;
                        try {
                                defaultValue = JSONUtils.toNumber(defaultOp.getConfiguredValue());
                        } catch (ParseException e) {
                                throw new PolicyViolationException("Unsupported default value", e);
                        }
                        LTEOperator gte = Utils.getOperatorByType(o1, o2, LTEOperator.class);
                        // The value of "default" must be less than or equal than to value of "lte"
                        if (AbstractNumberComparisonOperator.isLessThanOrEqual(defaultValue, gte.getConfiguredNumber())) {
                                return;
                        }
                        throw new PolicyViolationException("The value of default must be less than or equal to the value of lte");
                }
        }


        /**
         * Conditional {@code gte} / {@code lte} operator combination.
         */
        static class Combination_GTE_LTE extends ConditionalCombination {


                public static final ConditionalCombination INSTANCE = new Combination_GTE_LTE();


                private Combination_GTE_LTE() {
                        super(GTEOperator.NAME, LTEOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        GTEOperator gte = Utils.getOperatorByType(o1, o2, GTEOperator.class);
                        LTEOperator lte = Utils.getOperatorByType(o1, o2, LTEOperator.class);
                        if (AbstractNumberComparisonOperator.isGreaterThanOrEqual(lte.getConfiguredNumber(), gte.getConfiguredNumber())) {
                                // The value of "lte" must be greater than or equal to the value of "gte"
                                return;
                        }
                        throw new PolicyViolationException("The values of both gte and lte must be satisfiable");
                }
        }


        /**
         * Conditional {@code gte} / {@code one_of} operator combination.
         */
        static class Combination_GTE_OneOf extends ConditionalCombination {


                public static final ConditionalCombination INSTANCE = new Combination_GTE_OneOf();



                private Combination_GTE_OneOf() {
                        super(GTEOperator.NAME, OneOfOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        GTEOperator gte = Utils.getOperatorByType(o1, o2, GTEOperator.class);
                        OneOfOperator oneOf = Utils.getOperatorByType(o1, o2, OneOfOperator.class);
                        for (Object item: oneOf.getConfiguredJSONArray()) {
                                Number oneOfNumber;
                                try {
                                         oneOfNumber = JSONUtils.toNumber(item);
                                } catch (ParseException e) {
                                        throw new PolicyViolationException("The one_of values must be numbers", e);
                                }
                                if (AbstractNumberComparisonOperator.isGreaterThanOrEqual(oneOfNumber, gte.getConfiguredNumber())) {
                                        continue;
                                }
                                throw new PolicyViolationException("The one_of values must be greater than or equal to the gte value");
                        }
                }
        }


        /**
         * Conditional {@code lte} / {@code one_of} operator combination.
         */
        static class Combination_LTE_OneOf extends ConditionalCombination {


                public static final ConditionalCombination INSTANCE = new Combination_LTE_OneOf();


                private Combination_LTE_OneOf() {
                        super(LTEOperator.NAME, OneOfOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        LTEOperator lte = Utils.getOperatorByType(o1, o2, LTEOperator.class);
                        OneOfOperator oneOf = Utils.getOperatorByType(o1, o2, OneOfOperator.class);
                        for (Object item: oneOf.getConfiguredJSONArray()) {
                                Number oneOfNumber;
                                try {
                                         oneOfNumber = JSONUtils.toNumber(item);
                                } catch (ParseException e) {
                                        throw new PolicyViolationException("The one_of values must be numbers", e);
                                }
                                if (AbstractNumberComparisonOperator.isLessThanOrEqual(oneOfNumber, lte.getConfiguredNumber())) {
                                        continue;
                                }
                                throw new PolicyViolationException("The one_of values must be less than or equal to the lte value");
                        }
                }
        }


        /**
         * Conditional {@code except} / {@code value} operator combination.
         */
        static class Combination_Except_Value extends ConditionalCombination {


                public static final Combination_Except_Value INSTANCE = new Combination_Except_Value();


                private Combination_Except_Value() {
                        super(ExceptOperator.NAME, ValueOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        ExceptOperator except = Utils.getOperatorByType(o1, o2, ExceptOperator.class);
                        ValueOperator value = Utils.getOperatorByType(o1, o2, ValueOperator.class);
                        if (value.getConfiguredValue() instanceof List) {
                                // value configured with JSON array
                                List<?> valueJSONArray = Utils.configuredOperatorValueToList(value.getConfiguredValue());
                                for (Object item: except.getConfiguredJSONArray()) {
                                        if (valueJSONArray.contains(item)) {
                                                throw new PolicyViolationException("The values of except must not match value operator items");
                                        }
                                }
                        }

                        // value configured with another JSON type
                        if (except.getConfiguredJSONArray().contains(value.getConfiguredValue())) {
                                throw new PolicyViolationException("The values of except must not match value operator");
                        }
                }
        }


        /**
         * Conditional {@code except} / {@code add} operator combination.
         */
        static class Combination_Except_Add extends ConditionalCombination {


                public static final Combination_Except_Add INSTANCE = new Combination_Except_Add();


                private Combination_Except_Add() {
                        super(ExceptOperator.NAME, AddOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        ExceptOperator except = Utils.getOperatorByType(o1, o2, ExceptOperator.class);
                        AddOperator add = Utils.getOperatorByType(o1, o2, AddOperator.class);
                        for (Object item: except.getConfiguredJSONArray()) {
                                if (add.getConfiguredJSONArray().contains(item)) {
                                        throw new PolicyViolationException("The values of except must not match values of add");
                                }
                        }
                }
        }


        /**
         * Conditional {@code except} / {@code superset_of} operator combination.
         */
        static class Combination_Except_SupersetOf extends ConditionalCombination {


                public static final Combination_Except_SupersetOf INSTANCE = new Combination_Except_SupersetOf();


                private Combination_Except_SupersetOf() {
                        super(ExceptOperator.NAME, SupersetOfOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        ExceptOperator except = Utils.getOperatorByType(o1, o2, ExceptOperator.class);
                        SupersetOfOperator supersetOf = Utils.getOperatorByType(o1, o2, SupersetOfOperator.class);
                        for (Object item: except.getConfiguredJSONArray()) {
                                if (supersetOf.getConfiguredJSONArray().contains(item)) {
                                        throw new PolicyViolationException("The values of except must not match values of superset_of");
                                }
                        }
                }
        }


        @Override
        public Set<ConditionalCombination> conditionalCombinations() {
                Set<ConditionalCombination> combinations = new HashSet<>(super.conditionalCombinations());
                combinations.add(Combination_Default_GTE.INSTANCE);
                combinations.add(Combination_Default_LTE.INSTANCE);
                combinations.add(Combination_GTE_LTE.INSTANCE);
                combinations.add(Combination_GTE_OneOf.INSTANCE);
                combinations.add(Combination_LTE_OneOf.INSTANCE);
                combinations.add(Combination_Except_Value.INSTANCE);
                combinations.add(Combination_Except_Add.INSTANCE);
                combinations.add(Combination_Except_SupersetOf.INSTANCE);
                return Collections.unmodifiableSet(combinations);
        }
}
