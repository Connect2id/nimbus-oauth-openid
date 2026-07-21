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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.configurables.GenericConfigurable;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.util.Utils;

import java.util.AbstractMap;
import java.util.Collections;
import java.util.Map;
import java.util.Set;


/**
 * {@code value} operator.
 * <p>Example policy:
 * <pre>
 * "require_auth_time" : { "value": true }
 * </pre>
 * <p>Input:
 * <pre>
 * "require_auth_time" : false
 * </pre>
 * <p>Result:
 * <pre>
 * "require_auth_time" : true
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.1.1.
 * </ul>
 */
public class ValueOperator implements Operator, GenericConfigurable {


        public static final OperatorName NAME = new OperatorName("value");


        /**
         * Creates a new {@code value} operator with the specified configuration.
         *
         * @param value The configured value, {@code null} to remove the metadata parameter.
         *
         * @return The new operator.
         */
        public static ValueOperator create(final Object value) {
                ValueOperator valueOp = new ValueOperator();
                valueOp.configure(value);
                return valueOp;
        }


        private Object config;


        private boolean isConfigured = false;


        @Override
        public OperatorName getOperatorName() {
                return NAME;
        }


        @Override
        public Set<ActionType> getActionTypes() {
                return Collections.singleton(ActionType.MODIFY);
        }


        @Override
        public void configure(final Object value) {
                config = value;
                isConfigured = true;
        }


        @Override
        public void parseConfiguration(final Object jsonEntity)
                throws ParseException {
                configure(jsonEntity);
        }


        private void ensureOperatorIsConfigured() {
                if (!isConfigured) {
                        throw new IllegalStateException("The operator must be configured");
                }
        }


        @Override
        public Map.Entry<String, Object> toJSONObjectEntry() {
                ensureOperatorIsConfigured();
                return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), config);
        }


        @Override
        public Object getConfiguredValue() {
                return config;
        }


        @Override
        public Operator mergeSubordinate(final Operator other)
                throws PolicyViolationException {

                ValueOperator otherTyped = Utils.castForMerge(other, ValueOperator.class);

                ensureOperatorIsConfigured();
                otherTyped.ensureOperatorIsConfigured();

                if (getConfiguredValue().equals(otherTyped.getConfiguredValue())) {
                        return ValueOperator.create(otherTyped.getConfiguredValue());
                }

                throw new PolicyViolationException("Value mismatch");
        }


        @Override
        public Object apply(final Object value)
                throws PolicyViolationException {
                ensureOperatorIsConfigured();
                return config;
        }
}
