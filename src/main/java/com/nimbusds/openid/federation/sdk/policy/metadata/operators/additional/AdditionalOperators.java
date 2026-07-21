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
        public static final AdditionalOperators INSTANCE = new AdditionalOperators();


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
         * Conditional {@code one_of} / {@code gte} operator combination.
         */
        static class Combination_OneOf_GTE extends ConditionalCombination {


                public static final ConditionalCombination INSTANCE = new Combination_OneOf_GTE();



                private Combination_OneOf_GTE() {
                        super(OneOfOperator.NAME, GTEOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        OneOfOperator oneOf = Utils.getOperatorByType(o1, o2, OneOfOperator.class);
                        GTEOperator gte = Utils.getOperatorByType(o1, o2, GTEOperator.class);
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
         * Conditional {@code one_of} / {@code lte} operator combination.
         */
        static class Combination_OneOf_LTE extends ConditionalCombination {


                public static final ConditionalCombination INSTANCE = new Combination_OneOf_LTE();


                private Combination_OneOf_LTE() {
                        super(OneOfOperator.NAME, LTEOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        OneOfOperator oneOf = Utils.getOperatorByType(o1, o2, OneOfOperator.class);
                        LTEOperator lte = Utils.getOperatorByType(o1, o2, LTEOperator.class);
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
         * Conditional {@code value} / {@code except} operator combination.
         */
        static class Combination_Value_Except extends ConditionalCombination {


                public static final Combination_Value_Except INSTANCE = new Combination_Value_Except();


                private Combination_Value_Except() {
                        super(ValueOperator.NAME, ExceptOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        ValueOperator value = Utils.getOperatorByType(o1, o2, ValueOperator.class);
                        ExceptOperator except = Utils.getOperatorByType(o1, o2, ExceptOperator.class);
                        if (value.getConfiguredValue() instanceof List) {
                                // value configured with JSON array
                                for (Object valueItem: Utils.configuredOperatorValueToList(value.getConfiguredValue())) {
                                        if (except.getConfiguredJSONArray().contains(valueItem)) {
                                                throw new PolicyViolationException("The values of value must not match an except");
                                        }
                                }
                        }

                        // value configured with another JSON type
                        if (except.getConfiguredJSONArray().contains(value.getConfiguredValue())) {
                                throw new PolicyViolationException("The value must not match an except");
                        }
                }
        }


        /**
         * Conditional {@code add} / {@code except} operator combination.
         */
        static class Combination_Add_Except extends ConditionalCombination {


                public static final Combination_Add_Except INSTANCE = new Combination_Add_Except();


                private Combination_Add_Except() {
                        super(AddOperator.NAME, ExceptOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        AddOperator add = Utils.getOperatorByType(o1, o2, AddOperator.class);
                        ExceptOperator except = Utils.getOperatorByType(o1, o2, ExceptOperator.class);
                        for (Object addItem: add.getConfiguredJSONArray()) {
                                if (except.getConfiguredJSONArray().contains(addItem)) {
                                        throw new PolicyViolationException("The add values must not match an except");
                                }
                        }
                }
        }


        /**
         * Conditional {@code superset_of} / {@code except} operator combination.
         */
        static class Combination_SupersetOf_Except extends ConditionalCombination {


                public static final Combination_SupersetOf_Except INSTANCE = new Combination_SupersetOf_Except();


                private Combination_SupersetOf_Except() {
                        super(ExceptOperator.NAME, SupersetOfOperator.NAME);
                }


                @Override
                public void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                        throws PolicyViolationException {
                        SupersetOfOperator supersetOf = Utils.getOperatorByType(o1, o2, SupersetOfOperator.class);
                        ExceptOperator except = Utils.getOperatorByType(o1, o2, ExceptOperator.class);
                        for (Object item: supersetOf.getConfiguredJSONArray()) {
                                if (except.getConfiguredJSONArray().contains(item)) {
                                        throw new PolicyViolationException("The superset_of values must not match an except");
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
                combinations.add(Combination_OneOf_GTE.INSTANCE);
                combinations.add(Combination_OneOf_LTE.INSTANCE);
                combinations.add(Combination_Value_Except.INSTANCE);
                combinations.add(Combination_Add_Except.INSTANCE);
                combinations.add(Combination_SupersetOf_Except.INSTANCE);
                return Collections.unmodifiableSet(combinations);
        }
}
