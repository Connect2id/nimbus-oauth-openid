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


import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code one_of} operator.
 * <p>Example policy:
 * <pre>
 * "request_object_signing_alg" : { "one_of" : [ "ES256", "ES384", "ES512" ] }
 * </pre>
 * <p>Input:
 * <pre>
 * "request_object_signing_alg" : "ES384"
 * </pre>
 * <p>Result:
 * <pre>
 * "request_object_signing_alg" : "ES384"
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.1.4.
 * </ul>
 */
public class OneOfOperator extends AbstractSetBasedOperator {


        public static final OperatorName NAME = new OperatorName("one_of");


        /**
         * Creates a new {@code one_of} operator with the specified configuration.
         *
         * @param value The configured value. Must not be {@code null}.
         *
         * @return The new operator.
         */
        public static OneOfOperator create(final List<?> value) {
                OneOfOperator oneOf = new OneOfOperator();
                oneOf.configure(value);
                return oneOf;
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

                OneOfOperator otherTyped = Utils.castForMerge(other, OneOfOperator.class);

                // intersect
                Set<Object> intersection = new LinkedHashSet<>(config);
                intersection.retainAll(otherTyped.getConfiguredJSONArray());

                if (intersection.isEmpty()) {
                        throw new PolicyViolationException("Subordinate one_of operator merge produces empty intersection");
                }

                return OneOfOperator.create(new LinkedList<>(intersection));
        }


        @Override
        public Object apply(final Object value)
                throws PolicyViolationException {

                Utils.ensureOperatorIsConfigured(config);

                if (value == null) {
                        return null;
                }

                if (!config.contains(value)) {
                        throw new PolicyViolationException("Failed one_of check");
                }

                return value;
        }
}
