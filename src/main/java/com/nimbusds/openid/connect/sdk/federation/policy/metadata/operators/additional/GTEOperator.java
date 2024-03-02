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
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;


/**
 * {@code gte} (greater-than-or-equal) operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "default_max_age" : { "gte": 600 }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 * "default_max_age" : 1800
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "default_max_age" : 1800
 * </pre>
 */
public class GTEOperator extends AbstractNumberComparisonOperator {


        public static final OperatorName NAME = new OperatorName("gte");


        /**
         * Creates a new {@code gte} operator with the specified configuration.
         *
         * @param value The configured value. Must not be {@code null}.
         *
         * @return The new operator
         */
        public static GTEOperator create(final Number value) {
                GTEOperator gte = new GTEOperator();
                gte.configure(value);
                return gte;
        }


        @Override
        public OperatorName getOperatorName() {
                return NAME;
        }


        @Override
        public Operator mergeSubordinate(final Operator other)
                throws PolicyViolationException {

                GTEOperator otherTyped = Utils.castForMerge(other, GTEOperator.class);

                if (isGreaterThanOrEqual(otherTyped.getConfiguredNumber(), getConfiguredNumber())) {
                        return GTEOperator.create(otherTyped.getConfiguredNumber());
                }

                throw new PolicyViolationException("Subordinate gte operator must be greater than or equal");
        }


        @Override
        public Object apply(final Object value)
                throws PolicyViolationException {

                Utils.ensureOperatorIsConfigured(config);

                if (value == null) {
                        return null;
                }

                Number paramValue;
                try {
                        paramValue = JSONUtils.toNumber(value);
                } catch (ParseException e) {
                        throw new PolicyViolationException("Unsupported type");
                }

                if (isGreaterThanOrEqual(paramValue, getConfiguredNumber())) {
                        return value; // pass
                }

                throw new PolicyViolationException("Failed gte check");
        }
}
