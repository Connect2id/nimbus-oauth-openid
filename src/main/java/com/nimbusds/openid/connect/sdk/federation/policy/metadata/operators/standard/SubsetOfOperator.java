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
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code subset_of} operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "response_types" : { "subset_of" : [ "code", "code token", "code id_token" ] }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 * "response_types" : [ "code", "code id_token token", "code id_token" ]
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "response_types" : [ "code", "code id_token" ]
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class SubsetOfOperator extends AbstractSetBasedOperator {
	
	
	public static final OperatorName NAME = new OperatorName("subset_of");


	/**
	 * Creates a new {@code subset_of} operator with the specified
	 * configuration.
	 *
	 * @param value The configured value. Must not be {@code null}.
	 *
	 * @return The new operator.
	 */
	public static SubsetOfOperator create(final List<String> value) {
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
		return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(ActionType.CHECK, ActionType.MODIFIER)));
	}

	@Override
	public void ensureCombinationIsAllowed(final Operator other)
		throws PolicyViolationException {

		if (AddOperator.NAME.equals(other.getOperatorName())) {
			// The values of "add" MUST be a subset of the values of "subset_of"
			AddOperator add = (AddOperator) other;
			if (Utils.isSubset(add.getConfiguredStringList(), getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with add is not allowed: The values of add MUST be a subset of the values of subset_of");
		}

		if (DefaultOperator.NAME.equals(other.getOperatorName())) {
			// The values of "default" MUST be subset of the values of "subset_of"
			DefaultOperator defaultOp = (DefaultOperator) other;
			if (Utils.isSubset(Utils.configuredOperatorValueToList(defaultOp.getConfiguredValue()), getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with default is not allowed: The values of default MUST be subset of the values of subset_of");
		}

		if (EssentialOperator.NAME.equals(other.getOperatorName())) {
			return;
		}

		if (SupersetOfOperator.NAME.equals(other.getOperatorName())) {
			// The values of "subset_of" MUST be a superset of the values of "superset_of"
			SupersetOfOperator supersetOf = (SupersetOfOperator) other;
			if (Utils.isSuperset(getConfiguredStringList(), supersetOf.getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with superset_of is not allowed: The values of subset_of MUST be a superset of the values of superset_of");
		}

		throw new PolicyViolationException("Combination with " + other.getOperatorName() + " is not allowed");
	}


	@Override
	public Operator mergeSubordinate(final Operator other) 
		throws PolicyViolationException {
		
		SubsetOfOperator otherTyped = Utils.castForMerge(other, SubsetOfOperator.class);
		
		// intersect
		Set<String> intersection = new LinkedHashSet<>(config);
		intersection.retainAll(otherTyped.getConfiguredStringList());

		if (intersection.isEmpty()) {
			throw new PolicyViolationException("Subordinate subset_of operator merge resulted in empty intersection");
		}
		
		SubsetOfOperator merged = new SubsetOfOperator();
		merged.configure(new LinkedList<>(intersection));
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

		Set<String> intersection = new LinkedHashSet<>(stringListValue);
		intersection.retainAll(config);

		if (intersection.isEmpty()) {
			// If essential=false, remove metadata
			// If essential=true, policy exception
			return null;
		}

		return Collections.unmodifiableList(new LinkedList<>(intersection));
	}
}
