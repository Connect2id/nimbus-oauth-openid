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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators;

import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;

import java.util.Objects;
import java.util.Set;


/**
 * Conditional policy operator combination.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.
 * </ul>
 */
public abstract class ConditionalCombination {


        /**
         * Gets the first conditional combination that matches the specified operator name pair.
         *
         * @param pair   The operator name pair. Must not be {@code null}.
         * @param combos The set of conditional combinations to use. Must not be {@code null}.
         *
         * @return The first matching conditional combination, {@code null} if not found.
         */
        public static ConditionalCombination get(final Pair<OperatorName, OperatorName> pair,
                                                 final Set<ConditionalCombination> combos) {

                for (ConditionalCombination c: combos) {
                        if (c.getPair().equals(pair)) {
                                return c;
                        }
                }
                return null;
        }


        private final Pair<OperatorName, OperatorName> pair;


        /**
         * Creates a new conditional combination.
         *
         * @param n1 The name of the first operator. Must not be {@code null}.
         * @param n2 The name of the second operator. Must not be {@code null}.
         */
        public ConditionalCombination(final OperatorName n1, final OperatorName n2) {
                this(new Pair<>(n1, n2));
        }


        /**
         * Creates a new conditional combination.
         *
         * @param pair The pair of the operator names. Must not be {@code null}.
         */
        public ConditionalCombination(final Pair<OperatorName, OperatorName> pair) {
                this.pair = Objects.requireNonNull(pair);
        }


        /**
         * Returns the pair of the operator names.
         *
         * @return The pair of the operator names.
         */
        public Pair<OperatorName, OperatorName> getPair() {
                return pair;
        }


        /**
         * Ensures the combination of the specified two operators is allowed. The two operators must
         * be of different types / have different names.
         *
         * @param o1 The first operator. Must not be {@code null}.
         * @param o2 The second operator. Must not be {@code null}.
         *
         * @throws PolicyViolationException If the combination is not allowed.
         */
        public abstract void ensureCombinationIsAllowed(final Operator o1, final Operator o2)
                throws PolicyViolationException;


        @Override
        public boolean equals(Object o) {
                if (this == o) {
                        return true;
                }
                if (!(o instanceof ConditionalCombination)) {
                        return false;
                }
                ConditionalCombination that = (ConditionalCombination)o;
                return Objects.equals(getPair(), that.getPair());
        }


        @Override
        public int hashCode() {
                return Objects.hash(getPair());
        }
}
