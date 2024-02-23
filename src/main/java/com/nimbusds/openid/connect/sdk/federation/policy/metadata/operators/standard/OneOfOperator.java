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


import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ActionType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code one_of} operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "request_object_signing_alg" : { "one_of" : [ "ES256", "ES384", "ES512" ] }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 * "request_object_signing_alg" : "ES384"
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "request_object_signing_alg" : "ES384"
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class OneOfOperator extends AbstractSetBasedOperator {
	
	
	public static final OperatorName NAME = new OperatorName("one_of");


	/**
	 * Creates a new {@code one_of} operator with the specified
	 * configuration.
	 *
	 * @param value The configured value. Must not be {@code null}.
	 *
	 * @return The new operator.
	 */
	public static OneOfOperator create(final List<String> value) {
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
	public void ensureCombinationIsAllowed(final Operator other)
		throws PolicyViolationException {

		if (DefaultOperator.NAME.equals(other.getOperatorName())) {
			// The value of "default" MUST be among the "one_of" values
			DefaultOperator defaultOp = (DefaultOperator) other;
			if (getConfiguredStringList().contains(defaultOp.getConfiguredValue())) {
				return;
			}
			throw new PolicyViolationException("This combination with default is not allowed: The value of default MUST be among the one_of values");
		}

		if (EssentialOperator.NAME.equals(other.getOperatorName())) {
			return;
		}

		throw new PolicyViolationException("Combination with " + other.getOperatorName() + " is not allowed");
	}


	@Override
	public Operator mergeSubordinate(final Operator other)
		throws PolicyViolationException {
		
		OneOfOperator otherTyped = Utils.castForMerge(other, OneOfOperator.class);
		
		// intersect
		Set<String> intersection = new LinkedHashSet<>(config);
		intersection.retainAll(otherTyped.getConfiguredStringList());

		if (intersection.isEmpty()) {
			throw new PolicyViolationException("Subordinate one_of operator merge resulted in empty intersection");
		}

		OneOfOperator merged = new OneOfOperator();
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
		
		if (! config.contains(value)) {
			throw new PolicyViolationException("Value " + value + " not in one_of: " + config);
		}
		
		return value;
	}
}
