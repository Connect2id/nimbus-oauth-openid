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


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.AbstractSetBasedOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code except} operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "grant_types" : { "except": [ "implicit" ] }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 * "grant_types" : [ "implicit", "authorization_code" ]
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "grant_types" : [ "authorization_code" ]
 * </pre>
 */
public class ExceptOperator extends AbstractSetBasedOperator {


        public static final OperatorName NAME = new OperatorName("except");


        /**
         * Creates a new {@code except} operator with the specified
         * configuration.
         *
         * @param value The configured value. Must not be {@code null}.
         *
         * @return The new operator
         */
        public static ExceptOperator create(final List<?> value) {
                ExceptOperator except = new ExceptOperator();
                except.configure(value);
                return except;
        }


        @Override
        public OperatorName getOperatorName() {
                return NAME;
        }


        @Override
        public Set<ActionType> getActionTypes() {
                return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(ActionType.CHECK, ActionType.MODIFY)));
        }


        @Override
        public Operator mergeSubordinate(final Operator other)
                throws PolicyViolationException {

                ExceptOperator otherTyped = Utils.castForMerge(other, ExceptOperator.class);

                LinkedHashSet<Object> union = new LinkedHashSet<>(getConfiguredJSONArray());
                union.addAll(otherTyped.getConfiguredJSONArray());
                return ExceptOperator.create(new LinkedList<>(union));
        }


        @Override
        public Object apply(final Object value)
                throws PolicyViolationException {

                Utils.ensureOperatorIsConfigured(config);

                if (value == null) {
                        return null;
                }

                if (value instanceof List) {
                        // The metadata parameter is a JSON array
                        List<?> list;
                        try {
                                list = JSONUtils.toList(value);
                        } catch (ParseException e) {
                                throw new PolicyViolationException("Unsupported type");
                        }

                        List<Object> filtered = new LinkedList<>(list);
                        filtered.removeAll(config);
                        return Collections.unmodifiableList(filtered);
                }

                // The metadata parameter is another JSON type
                if (config.contains(value)) {
                        throw new PolicyViolationException("Failed except check");
                }

                return value;
        }
}
