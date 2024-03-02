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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.additional;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ActionType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.NumberConfigurable;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;

import java.math.BigDecimal;
import java.util.*;


/**
 * Abstract number comparison operator.
 */
abstract class AbstractNumberComparisonOperator implements Operator, NumberConfigurable {


        /**
         * The configuration.
         */
        protected Number config;


        @Override
        public Set<ActionType> getActionTypes() {
                return Collections.singleton(ActionType.CHECK);
        }


        @Override
        public void configure(final Number value) {
                config = Objects.requireNonNull(value);
        }


        @Override
        public void parseConfiguration(final Object jsonEntity)
                throws ParseException {
                try {
                        configure(JSONUtils.toNumber(jsonEntity));
                } catch (ParseException e) {
                        throw new ParseException("Illegal " + getOperatorName() + " operator configuration");
                }
        }


        @Override
        public Map.Entry<String, Object> toJSONObjectEntry() {
                Utils.ensureOperatorIsConfigured(config);
                return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), (Object) getConfiguredNumber());
        }


        @Override
        public Number getConfiguredNumber() {
                return config;
        }


        /**
         * Returns {@code true} if n1 >= n2.
         *
         * @param n1 The first number, n1. Must not be {@code null}.
         * @param n2 The second number, n1. Must not be {@code null}.
         *
         * @return {@code true} if the first number is greater than or equal
         *         to the second, else {@code false}.
         */
        static boolean isGreaterThanOrEqual(final Number n1, final Number n2) {
                return BigDecimal.valueOf(n1.doubleValue())
                        .compareTo(BigDecimal.valueOf(n2.doubleValue())) >= 0;
        }


        /**
         * Returns {@code true} if n1 <= n2.
         *
         * @param n1 The first number, n1. Must not be {@code null}.
         * @param n2 The second number, n1. Must not be {@code null}.
         *
         * @return {@code true} if the first number is less than or equal to
         *         the second, else {@code false}.
         */
        static boolean isLessThanOrEqual(final Number n1, final Number n2) {
                return BigDecimal.valueOf(n1.doubleValue())
                        .compareTo(BigDecimal.valueOf(n2.doubleValue())) <= 0;
        }
}
