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

import java.util.List;
import java.util.Set;


/**
 * Policy operator schema.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.
 * </ul>
 */
public interface OperatorSchema {


        /**
         * Returns the processing order of the operators.
         *
         * @return The names of the operators, in the order they must be processed.
         */
        List<OperatorName> processingOrder();


        /**
         * Creates a new operator instance for the specified name.
         *
         * @param name The operator name. Must not be {@code null}.
         *
         * @return The policy operator, {@code null} if not supported.
         */
        Operator createForName(final OperatorName name);


        /**
         * Returns the unconditionally allowed operator combinations.
         *
         * @return The unconditional combinations. Not {@code null}.
         */
        Set<Pair<OperatorName, OperatorName>> unconditionalCombinations();


        /**
         * Returns the conditionally allowed operator combinations.
         *
         * @return The conditional combinations. Not {@code null}.
         */
        Set<ConditionalCombination> conditionalCombinations();
}
