/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2023, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ActionType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.StringListConfigurable;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code superset_of} operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "request_object_signing_alg_values_supported" : { "superset_of ": [ "ES256", "RS256" ] }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 * "request_object_signing_alg_values_supported" : [ "ES256", "ES384", "RS256", "RS512" ]
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "request_object_signing_alg_values_supported" : [ "ES256", "ES384", "RS256", "RS512" ]
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class SupersetOfOperator extends AbstractSetBasedOperator implements StringListConfigurable {
	
	
	public static final OperatorName NAME = new OperatorName("superset_of");


	/**
	 * Creates a new {@code superset_of} operator with the specified
	 * configuration.
	 *
	 * @param value The configured value. Must not be {@code null}.
	 *
	 * @return The new operator.
	 */
	public static SupersetOfOperator create(final List<String> value) {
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
	public void ensureCombinationIsAllowed(final Operator other)
		throws PolicyViolationException {

		if (AddOperator.NAME.equals(other.getOperatorName())) {
			// The values of "add" MUST be a superset of the values of "superset_of"
			AddOperator add = (AddOperator) other;
			if (Utils.isSuperset(add.getConfiguredStringList(), getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with add is not allowed: The values of add MUST be a superset of the values of superset_of");
		}

		if (DefaultOperator.NAME.equals(other.getOperatorName())) {
			// The values of "default" MUST be a superset of the values of "superset_of"
			DefaultOperator defaultOp = (DefaultOperator) other;
			if (Utils.isSuperset(Utils.configuredOperatorValueToList(defaultOp.getConfiguredValue()), getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with default is not allowed: The values of default MUST be a superset of the values of superset_of");
		}

		if (EssentialOperator.NAME.equals(other.getOperatorName())) {
			return;
		}

		if (SubsetOfOperator.NAME.equals(other.getOperatorName())) {
			// The values of "subset_of" MUST be a superset of the values of "superset_of"
			SubsetOfOperator subsetOf = (SubsetOfOperator) other;
			if (Utils.isSuperset(subsetOf.getConfiguredStringList(), getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with subset_of is not allowed: The values of subset_of MUST be a superset of the values of superset_of");
		}

		throw new PolicyViolationException("Combination with " + other.getOperatorName() + " is not allowed");
	}


	@Override
	public Operator mergeSubordinate(final Operator other)
		throws PolicyViolationException {
		
		SupersetOfOperator otherTyped = Utils.castForMerge(other, SupersetOfOperator.class);
		
		// union
		Set<String> union = new LinkedHashSet<>(config);
		union.addAll(otherTyped.getConfiguredStringList());
		
		SupersetOfOperator merged = new SupersetOfOperator();
		merged.configure(new LinkedList<>(union));
		return merged;
	}


	@Override
	public Object apply(final Object value)
		throws PolicyViolationException {

		Utils.ensureOperatorIsConfigured(configType);

		if (value == null) {
			return null;
		}

		List<String> stringListValue;
		try {
			stringListValue = JSONUtils.toStringList(value);
		} catch (ParseException e) {
			throw new PolicyViolationException("Unsupported type");
		}

		List<String> missingValues = new LinkedList<>();
		for (String requiredValue: config) {
			if (! stringListValue.contains(requiredValue)) {
				missingValues.add(requiredValue);
			}
		}

		if (! missingValues.isEmpty()) {
			throw new PolicyViolationException("Missing superset_of values: " + missingValues);
		}

		return Collections.unmodifiableList(stringListValue);
	}
}
