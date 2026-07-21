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

package com.nimbusds.openid.federation.sdk.policy.metadata;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.ListUtils;
import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ConditionalCombination;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.StandardOperators;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Metadata parameter policy.
 *
 * @see MetadataPolicy
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.
 * </ul>
 */
public final class MetadataParameterPolicy implements Map.Entry<String, List<Operator>> {


        /**
         * The metadata parameter name.
         */
        private final String parameterName;


        /**
         * The operators, empty list if none.
         */
        private final List<Operator> operators;


        /**
         * The operator schema.
         */
        private final OperatorSchema operatorSchema;


        /**
         * Creates a new metadata parameter policy with a single operator. Uses the
         * {@link StandardOperators default policy operator schema} to determine the
         * {@link OperatorSchema#processingOrder() operator processing order}.
         *
         * @param metadataParameterName The metadata parameter name. Must not be {@code null}.
         * @param operator              The policy operator. Must not be {@code null}.
         *
         * @throws PolicyViolationException Should not occur, declared to align with the other
         *                                  constructors.
         */
        public MetadataParameterPolicy(final String metadataParameterName, final Operator operator)
                throws PolicyViolationException {

                this(metadataParameterName, Collections.singletonList(Objects.requireNonNull(operator)));
        }


        /**
         * Creates a new metadata parameter policy. Uses the
         * {@link StandardOperators default policy operator schema} to determine the
         * {@link OperatorSchema#processingOrder() operator processing order}.
         *
         * @param metadataParameterName The metadata parameter name. Must not be {@code null}.
         * @param operators             The policy operators, empty list or {@code null} if none.
         *
         * @throws PolicyViolationException If an illegal policy operator combination is found.
         */
        public MetadataParameterPolicy(final String metadataParameterName,
                                       final List<Operator> operators)
                throws PolicyViolationException {

                this(metadataParameterName, operators, StandardOperators.INSTANCE);
        }


        /**
         * Creates a new metadata parameter policy. Uses the specified
         * {@link OperatorSchema operator schema} to determine the
         * {@link OperatorSchema#processingOrder() operator processing order}.
         *
         * @param metadataParameterName The metadata parameter name. Must not be {@code null}.
         * @param operators             The policy operators, empty list or {@code null} if none.
         * @param operatorSchema        The policy operator schema. Must not be {@code null}.
         *
         * @throws PolicyViolationException If an illegal policy operator combination is found.
         */
        public MetadataParameterPolicy(final String metadataParameterName,
                                       final List<Operator> operators,
                                       final OperatorSchema operatorSchema)
                throws PolicyViolationException {

                ensureMetadataParameterName(metadataParameterName);
                parameterName = metadataParameterName;

                if (operators != null) {
                        this.operators = Collections.unmodifiableList(new ArrayList<>(ListUtils.removeNullItems(operators)));
                } else {
                        this.operators = Collections.emptyList();
                }

                this.operatorSchema = Objects.requireNonNull(operatorSchema);

                ensureCombinationsAreAllowed();
        }


        private static void ensureMetadataParameterName(final String metadataParameterName) {
                if (StringUtils.isBlank(metadataParameterName)) {
                        throw new IllegalArgumentException("The metadata parameter name must not be null or empty");
                }
        }


        /**
         * Ensures all operator combinations are allowed.
         *
         * @throws PolicyViolationException If an illegal operator combination is found.
         */
        private void ensureCombinationsAreAllowed()
                throws PolicyViolationException {

                for (Operator operator: operators) {

                        for (Operator otherOperator: operators) {

                                if (operator == otherOperator) {
                                        continue; // skip self
                                }

                                Pair<OperatorName, OperatorName> pair = new Pair<>(operator.getOperatorName(), otherOperator.getOperatorName());
                                if (operatorSchema.unconditionalCombinations().contains(pair)) {
                                        continue; // Allowed unconditional combination
                                }

                                ConditionalCombination conditionalCombination = ConditionalCombination.get(pair, operatorSchema.conditionalCombinations());

                                if (conditionalCombination == null) {
                                        throw new PolicyViolationException(
                                                "Illegal " + operator.getOperatorName() + " / " +
                                                        otherOperator.getOperatorName() + " operator combination");
                                }

                                try {
                                        conditionalCombination.ensureCombinationIsAllowed(operator, otherOperator);
                                } catch (PolicyViolationException e) {
                                        throw new PolicyViolationException(
                                                "Illegal " + operator.getOperatorName() + " / " +
                                                        otherOperator.getOperatorName() + " operator combination: " +
                                                        e.getMessage(),
                                                e);
                                }
                        }
                }
        }


        /**
         * Returns the parameter name.
         *
         * @return The parameter name.
         *
         * @see #getKey()
         */
        public String getMetadataParameterName() {
                return getKey();
        }


        /**
         * @see #getMetadataParameterName()
         */
        @Override
        public String getKey() {
                return parameterName;
        }


        /**
         * Returns the policy operators.
         *
         * @return The policy operators, empty list if none.
         *
         * @see #getValue()
         */
        public List<Operator> getOperators() {
                return getValue();
        }


        /**
         * @see #getOperators()
         */
        @Override
        public List<Operator> getValue() {
                return operators;
        }


        @Override
        public List<Operator> setValue(final List<Operator> operators) {
                throw new UnsupportedOperationException();
        }


        /**
         * Returns a map of the operators for this metadata parameter policy, in their
         * {@link OperatorSchema#processingOrder() processing order}. Policy operators that are not
         * supported by the configured {@link OperatorSchema} will be appended at the end, in no
         * particular order.
         *
         * @return The map, empty if no operations.
         */
        public Map<OperatorName, Operator> getOperatorsMap() {

                Map<OperatorName, Operator> map = new LinkedHashMap<>();

                if (CollectionUtils.isEmpty(getOperators())) {
                        return map;
                }

                for (OperatorName opName: operatorSchema.processingOrder()) {
                        for (Operator op: getOperators()) {
                                if (opName.equals(op.getOperatorName())) {
                                        map.put(opName, op);
                                }
                        }
                }

                // Append any custom operators at the end
                for (Operator op: getOperators()) {
                        if (!operatorSchema.processingOrder().contains(op.getOperatorName())) {
                                map.put(op.getOperatorName(), op);
                        }
                }

                return Collections.unmodifiableMap(map);
        }


        /**
         * Returns the configured policy operator schema.
         *
         * @return The policy operator schema.
         */
        public OperatorSchema getOperatorSchema() {
                return operatorSchema;
        }


        /**
         * Combines this metadata parameter policy with another from a subordinate entity.
         *
         * @param other The metadata parameter policy from a subordinate entity. Must not be
         *              {@code null}.
         *
         * @return The new combined metadata parameter policy.
         *
         * @throws PolicyViolationException If the parameter names don't match or another violation
         *                                  was encountered.
         */
        public MetadataParameterPolicy combineSubordinate(final MetadataParameterPolicy other)
                throws PolicyViolationException {

                if (!getMetadataParameterName().equals(other.getMetadataParameterName())) {
                        throw new PolicyViolationException("The metadata parameter name of the subordinate policy does not match: " + other.getMetadataParameterName());
                }

                if (!getOperatorSchema().equals(other.getOperatorSchema())) {
                        throw new PolicyViolationException("The subordinate policy operator schema does not match");
                }

                List<Operator> combined = new LinkedList<>();

                Map<OperatorName, Operator> thisMap = getOperatorsMap();
                Map<OperatorName, Operator> subordinateMap = other.getOperatorsMap();

                // Copy operations not present in either
                for (OperatorName name: thisMap.keySet()) {
                        if (!subordinateMap.containsKey(name)) {
                                combined.add(thisMap.get(name));
                        }
                }
                for (OperatorName name: subordinateMap.keySet()) {
                        if (!thisMap.containsKey(name)) {
                                combined.add(subordinateMap.get(name));
                        }
                }

                // Merge operations present in both entries
                for (OperatorName opName: thisMap.keySet()) {
                        if (subordinateMap.containsKey(opName)) {
                                Operator op1 = thisMap.get(opName);
                                combined.add(op1.mergeSubordinate(subordinateMap.get(opName)));
                        }
                }

                return new MetadataParameterPolicy(getMetadataParameterName(), combined, getOperatorSchema());
        }


        /**
         * Applies this metadata parameter policy to the specified metadata parameter value.
         *
         * @param metadataParameterValue The metadata parameter value, {@code null} if not
         *                               specified.
         *
         * @return The resulting value, if {@code null} the metadata parameter must be removed.
         *
         * @throws PolicyViolationException On a policy violation.
         */
        public Object apply(final Object metadataParameterValue)
                throws PolicyViolationException {

                if (CollectionUtils.isEmpty(getValue())) {
                        // no ops
                        return metadataParameterValue;
                }

                // Apply the operators one by one, in defined order
                Object updatedValue = metadataParameterValue;

                for (Map.Entry<OperatorName, Operator> en: getOperatorsMap().entrySet()) {

                        Operator operator = en.getValue();

                        try {
                                updatedValue = operator.apply(updatedValue);
                        } catch (PolicyViolationException e) {
                                throw new PolicyViolationException("Invalid " + getMetadataParameterName() + ": " + e.getMessage(), e);
                        }
                }

                return updatedValue;
        }


        /**
         * Returns a JSON object representation of this metadata parameter policy.
         *
         * @return The JSON object, preserving the ordering of the members, {@code null} if no
         * operators are present.
         */
        public JSONObject toJSONObject() {

                if (CollectionUtils.isEmpty(getValue())) {
                        return null;
                }

                JSONObject jsonObject = new JSONObject();
                for (Operator operator: getValue()) {
                        // E.g. "subset_of": ["code", "code token", "code id_token"]}
                        Map.Entry<String, Object> en = operator.toJSONObjectEntry();
                        jsonObject.put(en.getKey(), en.getValue());
                }

                return jsonObject;
        }


        /**
         * Parses a metadata parameter policy. This method is intended for metadata parameter
         * policies that include standard {@link Operator}s only, to be instantiated via the
         * {@link StandardOperators} schema.
         *
         * @param metadataParameterName The metadata parameter name. Must not be {@code null}.
         * @param policySpec            The policy as a JSON object. Must not be {@code null}.
         * @param critical              Critical non-standard operators, empty set or {@code null}
         *                              if none.
         *
         * @return The policy entry for the metadata parameter.
         *
         * @throws ParseException           On a JSON parsing exception.
         * @throws PolicyViolationException On a policy violation.
         */
        public static MetadataParameterPolicy parse(final String metadataParameterName,
                                                    final JSONObject policySpec,
                                                    final Set<OperatorName> critical)
                throws ParseException, PolicyViolationException {

                return parse(metadataParameterName, policySpec, critical, StandardOperators.INSTANCE);
        }


        /**
         * Parses a metadata parameter policy. This method is intended for metadata parameter
         * policies that include non-standard {@link Operator}s, to be instantiated via the supplied
         * {@link OperatorSchema}.
         *
         * @param metadataParameterName The metadata parameter name. Must not be {@code null}.
         * @param policySpec            The policy as a JSON object. Must not be {@code null}.
         * @param critical              Critical non-standard operators, empty set or {@code null}
         *                              if none.
         * @param operatorSchema        The policy operator schema. Must not be {@code null}.
         *
         * @return The metadata parameter policy.
         *
         * @throws ParseException           On a JSON parsing exception.
         * @throws PolicyViolationException On a policy violation.
         */
        public static MetadataParameterPolicy parse(final String metadataParameterName,
                                                    final JSONObject policySpec,
                                                    final Set<OperatorName> critical,
                                                    final OperatorSchema operatorSchema)
                throws ParseException, PolicyViolationException {

                List<Operator> operators = new LinkedList<>();

                for (String opNameString: policySpec.keySet()) {

                        Operator op = operatorSchema.createForName(OperatorName.parse(opNameString));

                        if (op == null) {
                                // Operator is not supported
                                OperatorName opName = new OperatorName(opNameString);
                                if (CollectionUtils.contains(critical, opName)) {
                                        // The operator is critical
                                        throw new PolicyViolationException("Unsupported critical policy operator: " + opNameString);
                                }
                                continue; // Ignore unsupported operator
                        }
                        op.parseConfiguration(policySpec.get(opNameString));
                        operators.add(op);
                }

                return new MetadataParameterPolicy(metadataParameterName, operators, operatorSchema);
        }
}
