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
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ActionType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.GenericConfigurable;

import java.util.AbstractMap;
import java.util.Collections;
import java.util.Map;
import java.util.Set;


/**
 * {@code default} operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "require_auth_time": { "default" : true }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 *
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "require_auth_time" : true
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class DefaultOperator implements Operator, GenericConfigurable {
	
	
	public static final OperatorName NAME = new OperatorName("default");


	/**
	 * Creates a new {@code default} operator with the specified
	 * configuration.
	 *
	 * @param value The configured default value. Must not be {@code null}.
	 *
	 * @return The new operator.
	 */
	public static DefaultOperator create(final Object value) {
		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure(value);
		return defaultOp;
	}


	private Object config;
	
	
	@Override
	public OperatorName getOperatorName() {
		return NAME;
	}


	@Override
	public Set<ActionType> getActionTypes() {
		return Collections.singleton(ActionType.MODIFIER);
	}

	@Override
	public void configure(final Object value) {
		if (value == null) {
			throw new IllegalArgumentException("The default value must not be null");
		}
		config = value;
	}


	@Override
	public void parseConfiguration(final Object jsonEntity)
		throws ParseException {

		if (jsonEntity == null) {
			throw new ParseException("The default value must not be null");
		}

		config = jsonEntity;
	}


	@Override
	public Object getConfiguredValue() {
		return config;
	}


	@Override
	public Map.Entry<String,Object> toJSONObjectEntry() {
		Utils.ensureOperatorIsConfigured(config);
		return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), config);
	}


	@Override
	public void ensureCombinationIsAllowed(final Operator other)
		throws PolicyViolationException {

		if (AddOperator.NAME.equals(other.getOperatorName())) {
			return;
		}

		if (EssentialOperator.NAME.equals(other.getOperatorName())) {
			return;
		}

		if (OneOfOperator.NAME.equals(other.getOperatorName())) {
			// The value of "default" MUST be among the "one_of" values
			OneOfOperator oneOf = (OneOfOperator) other;
			if (oneOf.getConfiguredStringList().contains(getConfiguredValue())) {
				return;
			}
			throw new PolicyViolationException("This combination with one_of is not allowed: The value of default MUST be among the one_of values");
		}

		if (SubsetOfOperator.NAME.equals(other.getOperatorName())) {
			// The values of "default" MUST be subset of the values of "subset_of"
			SubsetOfOperator subsetOf = (SubsetOfOperator) other;
			if (Utils.isSubset(Utils.configuredOperatorValueToList(getConfiguredValue()), subsetOf.getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with subset_of is not allowed: The values of default MUST be subset of the values of subset_of");
		}

		if (SupersetOfOperator.NAME.equals(other.getOperatorName())) {
			// The values of "default" MUST be a superset of the values of "superset_of"
			SupersetOfOperator supersetOf = (SupersetOfOperator) other;
			if (Utils.isSuperset(Utils.configuredOperatorValueToList(getConfiguredValue()), supersetOf.getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with superset_of is not allowed: The values of default MUST be a superset of the values of superset_of");
		}

		throw new PolicyViolationException("Combination with " + other.getOperatorName() + " is not allowed");
	}


	@Override
	public Operator mergeSubordinate(final Operator other)
		throws PolicyViolationException {
		
		DefaultOperator otherTyped = Utils.castForMerge(other, DefaultOperator.class);

		if (config.equals(otherTyped.config)) {
			DefaultOperator copy = new DefaultOperator();
			copy.configure(config);
			return copy;
		}
		
		throw new PolicyViolationException("Subordinate default operator does not match");
	}
	
	
	@Override
	public Object apply(final Object value)
		throws PolicyViolationException {
		
		Utils.ensureOperatorIsConfigured(config);

		if (value != null) {
			// A value is present
			return value;
		}

		// Return default value
		return config;
	}
}
