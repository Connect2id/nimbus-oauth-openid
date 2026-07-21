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
import com.nimbusds.oauth2.sdk.util.JSONUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code subset_of} operator.
 * <p>Example policy:
 * <pre>
 * "response_types" : { "subset_of" : [ "code", "code token", "code id_token" ] }
 * </pre>
 * <p>Input:
 * <pre>
 * "response_types" : [ "code", "code id_token token", "code id_token" ]
 * </pre>
 * <p>Result:
 * <pre>
 * "response_types" : [ "code", "code id_token" ]
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.1.5.
 * </ul>
 */
public class SubsetOfOperator extends AbstractSetBasedOperator {


        public static final OperatorName NAME = new OperatorName("subset_of");


        /**
         * Creates a new {@code subset_of} operator with the specified configuration.
         *
         * @param value The configured value. Must not be {@code null}.
         *
         * @return The new operator.
         */
        public static SubsetOfOperator create(final List<?> value) {
                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.configure(value);
                return subsetOf;
        }


        @Override
        public OperatorName getOperatorName() {
                return NAME;
        }


        @Override
        public Set<ActionType> getActionTypes() {
                return ActionType.BOTH;
        }


        @Override
        public Operator mergeSubordinate(final Operator other)
                throws PolicyViolationException {

                SubsetOfOperator otherTyped = Utils.castForMerge(other, SubsetOfOperator.class);

                // intersect
                Set<Object> intersection = new LinkedHashSet<>(getConfiguredJSONArray());
                intersection.retainAll(otherTyped.getConfiguredJSONArray());

                if (intersection.isEmpty()) {
                        throw new PolicyViolationException("Subordinate subset_of operator merge produces empty intersection");
                }

                return SubsetOfOperator.create(new LinkedList<>(intersection));
        }


        @Override
        public Object apply(final Object value)
                throws PolicyViolationException {

                Utils.ensureOperatorIsConfigured(config);

                if (value == null) {
                        return null;
                }

                List<?> list;
                try {
                        list = JSONUtils.toList(value);
                } catch (ParseException e) {
                        throw new PolicyViolationException("Unsupported type", e);
                }

                Set<Object> intersection = new LinkedHashSet<>(list);
                intersection.retainAll(config);

                if (intersection.isEmpty()) {
                        // If essential=false, remove metadata
                        // If essential=true, policy exception
                        return null;
                }

                return Collections.unmodifiableList(new LinkedList<>(intersection));
        }
}
