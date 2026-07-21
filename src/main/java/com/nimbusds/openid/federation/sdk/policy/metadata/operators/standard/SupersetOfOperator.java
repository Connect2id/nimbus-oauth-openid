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
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.configurables.JSONArrayConfigurable;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code superset_of} operator.
 * <p>Example policy:
 * <pre>
 * "request_object_signing_alg_values_supported" : { "superset_of ": [ "ES256", "RS256" ] }
 * </pre>
 * <p>Input:
 * <pre>
 * "request_object_signing_alg_values_supported" : [ "ES256", "ES384", "RS256", "RS512" ]
 * </pre>
 * <p>Result:
 * <pre>
 * "request_object_signing_alg_values_supported" : [ "ES256", "ES384", "RS256", "RS512" ]
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.1.6.
 * </ul>
 */
public class SupersetOfOperator extends AbstractSetBasedOperator implements JSONArrayConfigurable {


        public static final OperatorName NAME = new OperatorName("superset_of");


        /**
         * Creates a new {@code superset_of} operator with the specified configuration.
         *
         * @param value The configured value. Must not be {@code null}.
         *
         * @return The new operator.
         */
        public static SupersetOfOperator create(final List<?> value) {
                SupersetOfOperator supersetOf = new SupersetOfOperator();
                supersetOf.configure(value);
                return supersetOf;
        }


        @Override
        public OperatorName getOperatorName() {
                return NAME;
        }


        @Override
        public Set<ActionType> getActionTypes() {
                return Collections.singleton(ActionType.CHECK);
        }


        @Override
        public Operator mergeSubordinate(final Operator other)
                throws PolicyViolationException {

                SupersetOfOperator otherTyped = Utils.castForMerge(other, SupersetOfOperator.class);

                // union
                Set<Object> union = new LinkedHashSet<>(getConfiguredJSONArray());
                union.addAll(otherTyped.getConfiguredJSONArray());
                return SupersetOfOperator.create(new LinkedList<>(union));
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

                List<Object> missingItems = new LinkedList<>();
                for (Object requiredItem: config) {
                        if (!list.contains(requiredItem)) {
                                missingItems.add(requiredItem);
                        }
                }

                if (!missingItems.isEmpty()) {
                        throw new PolicyViolationException("Failed superset_of check");
                }

                return Collections.unmodifiableList(list);
        }
}
