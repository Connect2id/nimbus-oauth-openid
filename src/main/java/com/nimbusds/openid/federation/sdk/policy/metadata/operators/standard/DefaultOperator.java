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
 * {@code default} operator.
 * <p>Example policy:
 * <pre>
 * "require_auth_time": { "default" : true }
 * </pre>
 * <p>Input:
 * <pre>
 * </pre>
 * <p>Result:
 * <pre>
 * "require_auth_time" : true
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.1.3.
 * </ul>
 */
public class DefaultOperator implements Operator, GenericConfigurable {


        public static final OperatorName NAME = new OperatorName("default");


        /**
         * Creates a new {@code default} operator with the specified configuration.
         *
         * @param value The configured default value. Must not be {@code null}.
         *
         * @return The new operator.
         */
        public static DefaultOperator create(final Object value) {
                DefaultOperator defaultOp = new DefaultOperator();
                defaultOp.configure(value);
                return defaultOp;
        }


        private Object config;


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
                if (value == null) {
                        throw new IllegalArgumentException("The default value must not be null");
                }
                config = value;
        }


        @Override
        public void parseConfiguration(final Object jsonEntity)
                throws ParseException {

                if (jsonEntity == null) {
                        throw new ParseException("The default value must not be null");
                }

                config = jsonEntity;
        }


        @Override
        public Object getConfiguredValue() {
                return config;
        }


        @Override
        public Map.Entry<String, Object> toJSONObjectEntry() {
                Utils.ensureOperatorIsConfigured(config);
                return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), config);
        }


        @Override
        public Operator mergeSubordinate(final Operator other)
                throws PolicyViolationException {

                DefaultOperator otherTyped = Utils.castForMerge(other, DefaultOperator.class);

                if (getConfiguredValue().equals(otherTyped.getConfiguredValue())) {
                        // Copy
                        return DefaultOperator.create(getConfiguredValue());
                }

                throw new PolicyViolationException("Subordinate default operator does not match");
        }


        @Override
        public Object apply(final Object value)
                throws PolicyViolationException {

                Utils.ensureOperatorIsConfigured(config);

                if (value != null) {
                        // A value is present
                        return value;
                }

                // Return default value
                return config;
        }
}
