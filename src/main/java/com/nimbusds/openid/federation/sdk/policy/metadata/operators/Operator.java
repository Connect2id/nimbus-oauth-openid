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


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;

import java.util.Map;
import java.util.Set;


/**
 * Metadata parameter policy operator.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.
 * </ul>
 */
public interface Operator {


        /**
         * Returns the name identifying the operator.
         *
         * @return The operator name.
         */
        OperatorName getOperatorName();


        /**
         * Returns the action types of the operator.
         *
         * @return The action types.
         */
        Set<ActionType> getActionTypes();


        /**
         * Parses and applies an operator configuration from the specified JSON entity.
         *
         * @param jsonEntity The JSON entity. Must not be {@code null}.
         *
         * @throws ParseException On a parse exception.
         */
        void parseConfiguration(final Object jsonEntity)
                throws ParseException;


        /**
         * Returns a JSON object entry representation of the operator.
         *
         * @return The JSON object entry.
         */
        Map.Entry<String, Object> toJSONObjectEntry();


        /**
         * Merges an operator from a subordinate entity.
         *
         * @param other The operator to merge. Must have the same name operator name, be from a
         *              subordinate entity and not be {@code null}.
         *
         * @return The resulting new operator.
         *
         * @throws PolicyViolationException On a merge exception.
         */
        Operator mergeSubordinate(final Operator other)
                throws PolicyViolationException;


        /**
         * Applies an operator to the specified metadata parameter value.
         *
         * @param value The metadata parameter value, {@code null} if the metadata parameter is
         *              absent (removed). When not {@code null} must represent a valid JSON entity.
         *
         * @return The resulting value, {@code null} if the value was removed. When not {@code null}
         * must represent a valid JSON entity.
         *
         * @throws PolicyViolationException If the operator couldn't be applied, for example due to
         *                                  an unsupported JSON type of the metadata parameter
         *                                  value.
         */
        Object apply(final Object value)
                throws PolicyViolationException;
}
