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

package com.nimbusds.openid.federation.sdk.policy.metadata;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.StandardOperators;
import net.minidev.json.JSONAware;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Metadata policy for a federation entity.
 * <p>Example:
 * <pre>
 * {
 *   "scopes" : {
 *       "subset_of"   : [ "openid", "eduperson", "phone" ],
 *       "superset_of" : [ "openid" ],
 *       "default"     : [ "openid", "eduperson" ]
 *   },
 *   "id_token_signed_response_alg" : {
 *       "one_of" : [ "ES256", "ES384", "ES512" ]
 *   },
 *   "contacts" : {
 *       "add" : [ "helpdesk@federation.example.org" ]
 *   },
 *   "application_type" : {
 *       "value": "web"
 *   }
 * }
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.
 * </ul>
 */
public final class MetadataPolicy implements JSONAware {


        /**
         * The metadata parameter policies, keyed by metadata parameter name.
         */
        private final Map<String, MetadataParameterPolicy> policyMap;


        /**
         * Creates a new empty metadata policy for a federation entity.
         */
        public MetadataPolicy() {
                policyMap = Collections.emptyMap();
        }


        /**
         * Creates a new metadata policy for a federation entity.
         *
         * @param metadataParameterPolicies The metadata parameter policies, empty collection or
         *                                  {@code null} if none.
         *
         * @throws IllegalArgumentException If there is more than one metadata parameter policy for
         *                                  a given metadata parameter name.
         */
        public MetadataPolicy(final Collection<MetadataParameterPolicy> metadataParameterPolicies) {

                if (metadataParameterPolicies == null) {
                        policyMap = Collections.emptyMap();
                        return;
                }

                Map<String, MetadataParameterPolicy> map = new LinkedHashMap<>();

                for (MetadataParameterPolicy parameterPolicy: metadataParameterPolicies) {
                        if (map.containsKey(parameterPolicy.getMetadataParameterName())) {
                                throw new IllegalArgumentException("Found more than one policy for a metadata parameter");
                        }
                        map.put(parameterPolicy.getMetadataParameterName(), parameterPolicy);
                }

                policyMap = Collections.unmodifiableMap(map);
        }


        /**
         * Returns the metadata policy entry for the specified metadata parameter name.
         *
         * @param parameterName The parameter name. Must not be {@code null}.
         *
         * @return The policy entry for the parameter, {@code null} if none.
         */
        public MetadataParameterPolicy getMetadataParameterPolicy(final String parameterName) {

                return policyMap.get(parameterName);
        }


        /**
         * Returns the metadata parameter policies.
         *
         * @return The metadata parameter policies.
         */
        public Collection<MetadataParameterPolicy> getMetadataParameterPolicies() {

                return policyMap.values();
        }


        /**
         * Returns {@code true} if any of the specified operator names are contained in this
         * metadata policy.
         *
         * @param operatorNames The operator names. Must not be {@code null}.
         *
         * @return {@code true} if any of the operator names are contained, else {@code false}.
         */
        public boolean containsAny(final Set<OperatorName> operatorNames) {

                if (operatorNames.isEmpty()) {
                        return false;
                }

                for (MetadataParameterPolicy parameterPolicy: getMetadataParameterPolicies()) {
                        for (OperatorName operatorName: operatorNames) {
                                if (parameterPolicy.getOperatorsMap().containsKey(operatorName)) {
                                        return true;
                                }
                        }
                }
                return false;
        }


        /**
         * Applies this metadata policy to the specified metadata.
         *
         * @param metadata The metadata as a JSON object. May be {@code null}.
         *
         * @return The resulting metadata, {@code null} if not specified.
         *
         * @throws PolicyViolationException On a policy violation.
         */
        public JSONObject applyTo(final JSONObject metadata)
                throws PolicyViolationException {

                if (metadata == null) {
                        return null;
                }

                JSONObject result = new JSONObject();

                // Copy all metadata parameters that are not subject to policy
                for (String metadataParameterName: metadata.keySet()) {
                        if (!policyMap.containsKey(metadataParameterName)) {
                                result.put(metadataParameterName, metadata.get(metadataParameterName));
                        }
                }

                // Apply policy
                for (String metadataParameterName: policyMap.keySet()) {

                        Object metadataValue = metadata.get(metadataParameterName);
                        MetadataParameterPolicy policy = getMetadataParameterPolicy(metadataParameterName);

                        Object resultValue = policy.apply(metadataValue);

                        if (resultValue != null) {
                                result.put(metadataParameterName, resultValue);
                        }
                }

                return result;
        }


        /**
         * Returns a JSON object representation of this metadata policy.
         *
         * @return The JSON object.
         */
        public JSONObject toJSONObject() {

                JSONObject jsonObject = new JSONObject();

                for (MetadataParameterPolicy parameterPolicy: getMetadataParameterPolicies()) {
                        JSONObject parameterPolicyJSONObject = parameterPolicy.toJSONObject();
                        if (parameterPolicyJSONObject == null) {
                                continue;
                        }
                        jsonObject.put(parameterPolicy.getKey(), parameterPolicyJSONObject);
                }

                return jsonObject;
        }


        @Override
        public String toJSONString() {
                return toJSONObject().toJSONString();
        }


        @Override
        public String toString() {
                return toJSONString();
        }


        /**
         * Merges the specified subordinate metadata policy into this one.
         *
         * @param other The metadata policy of the subordinate entity. Must not be {@code null}.
         *
         * @return The new merged metadata policy.
         *
         * @throws PolicyViolationException On a metadata policy violation.
         */
        public MetadataPolicy mergeSubordinate(final MetadataPolicy other)
                throws PolicyViolationException {

                Map<String, MetadataParameterPolicy> combined = new LinkedHashMap<>();

                for (MetadataParameterPolicy parameterPolicy: getMetadataParameterPolicies()) {

                        // Check if the subordinate entity has a policy for the metadata parameter
                        MetadataParameterPolicy subordinateParameterPolicy = other.getMetadataParameterPolicy(parameterPolicy.getMetadataParameterName());

                        if (subordinateParameterPolicy != null) {
                                // Combine and add
                                MetadataParameterPolicy combinedParameterPolicy;

                                try {
                                        combinedParameterPolicy = parameterPolicy.combineSubordinate(subordinateParameterPolicy);
                                } catch (PolicyViolationException e) {
                                        throw new PolicyViolationException("Illegal subordinate " + parameterPolicy.getMetadataParameterName() + " policy: " + e.getMessage());
                                }
                                combined.put(parameterPolicy.getMetadataParameterName(), combinedParameterPolicy);
                        } else {
                                // The subordinate entity has no policy for the metadata parameter
                                combined.put(parameterPolicy.getMetadataParameterName(), parameterPolicy);
                        }
                }

                // Copy the remaining metadata parameter policies from the subordinate
                for (MetadataParameterPolicy subordinateParameterPolicy: other.getMetadataParameterPolicies()) {
                        if (combined.containsKey(subordinateParameterPolicy.getMetadataParameterName())) {
                                continue; // already present, skip
                        }
                        combined.put(subordinateParameterPolicy.getMetadataParameterName(), subordinateParameterPolicy);
                }

                return new MetadataPolicy(combined.values());
        }


        /**
         * Parses a metadata policy for a federation entity. This method uses the
         * {@link StandardOperators default policy operator schema}.
         *
         * @param policyObject The metadata policy JSON object. Must not be {@code null}.
         * @param critical     Critical non-standard operators, empty set or {@code null} if none.
         *
         * @return The metadata policy.
         *
         * @throws ParseException           On a JSON parsing exception.
         * @throws PolicyViolationException On a policy violation.
         */
        public static MetadataPolicy parse(final JSONObject policyObject,
                                           final Set<OperatorName> critical)
                throws ParseException, PolicyViolationException {

                return parse(policyObject, critical, StandardOperators.INSTANCE);
        }


        /**
         * Parses a metadata policy for a federation entity. To support non-standard operators, pass
         * a custom {@link OperatorSchema policy operator schema}.
         *
         * @param policyObject   The metadata policy JSON object. Must not be {@code null}.
         * @param critical       Critical non-standard operators, empty set or {@code null} if
         *                       none.
         * @param operatorSchema The policy operator schema. Must not be {@code null}.
         *
         * @return The metadata policy.
         *
         * @throws ParseException           On JSON parsing exception.
         * @throws PolicyViolationException On a policy violation.
         */
        public static MetadataPolicy parse(final JSONObject policyObject,
                                           final Set<OperatorName> critical,
                                           final OperatorSchema operatorSchema)
                throws ParseException, PolicyViolationException {

                Collection<MetadataParameterPolicy> metadataParameterPolicies = new LinkedHashSet<>();

                for (String metadataParameterName: policyObject.keySet()) {

                        JSONObject parameterPolicyJSONObject = JSONObjectUtils.getJSONObject(
                                policyObject,
                                metadataParameterName);

                        metadataParameterPolicies.add(
                                MetadataParameterPolicy.parse(
                                        metadataParameterName,
                                        parameterPolicyJSONObject,
                                        critical,
                                        operatorSchema)
                        );
                }

                return new MetadataPolicy(metadataParameterPolicies);
        }


        /**
         * Parses a metadata policy for a federation entity. This method uses the
         * {@link StandardOperators default policy operator schema}.
         *
         * @param policyObjectString The metadata policy JSON object string. Must not be
         *                           {@code null}.
         * @param critical           Critical non-standard operators, empty set or {@code null} if
         *                           none.
         *
         * @return The metadata policy.
         *
         * @throws ParseException           On a JSON parsing exception.
         * @throws PolicyViolationException On a policy violation.
         */
        public static MetadataPolicy parse(final String policyObjectString,
                                           final Set<OperatorName> critical)
                throws ParseException, PolicyViolationException {

                return parse(policyObjectString, critical, StandardOperators.INSTANCE);
        }


        /**
         * Parses a metadata policy for a federation entity. Tosupport non-standard operators pass a
         * custom {@link OperatorSchema policy operator schema}.
         *
         * @param policyObjectString The metadata policy JSON object string. Must not be
         *                           {@code null}.
         * @param critical           Critical non-standard operators, empty set or {@code null} if
         *                           none.
         * @param operatorSchema     The policy operator schema. Must not be {@code null}.
         *
         * @return The metadata policy.
         *
         * @throws ParseException           On JSON parsing exception.
         * @throws PolicyViolationException On a policy violation.
         */
        public static MetadataPolicy parse(final String policyObjectString,
                                           final Set<OperatorName> critical,
                                           final OperatorSchema operatorSchema)
                throws ParseException, PolicyViolationException {

                return parse(JSONObjectUtils.parse(policyObjectString), critical, operatorSchema);
        }
}
