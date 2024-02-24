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
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.JSONArrayConfigurable;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;

import java.util.*;


/**
 * {@code add} operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "contacts" : { "add" : [ "support@federation.example.com" ] }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 * "contacts" : [ "support@org.example.com" ]
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "contacts" : [ "support@org.example.com", "support@federation.example.com" ]
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class AddOperator implements Operator, JSONArrayConfigurable {
	
	
	public static final OperatorName NAME = new OperatorName("add");


	/**
	 * Creates a new {@code add} operator with the specified configuration.
	 *
	 * @param value The configured value. Must not be {@code null}.
	 *
	 * @return The new operator.
	 */
	public static AddOperator create(final List<?> value) {
		AddOperator add = new AddOperator();
		add.configure(value);
		return add;
	}


	private List<?> config;
	
	
	@Override
	public OperatorName getOperatorName() {
		return NAME;
	}


	@Override
	public Set<ActionType> getActionTypes() {
		return Collections.singleton(ActionType.MODIFIER);
	}

	@Override
	public void configure(final List<?> value) {
		this.config = Collections.unmodifiableList(value);
	}
	
	
	@Override
	public void parseConfiguration(final Object jsonEntity)
		throws ParseException {
		try {
			configure(JSONUtils.toList(jsonEntity));
		} catch (ParseException e) {
			throw new ParseException("Illegal add operator configuration");
		}
	}
	
	
	@Override
	public Map.Entry<String,Object> toJSONObjectEntry() {
		Utils.ensureOperatorIsConfigured(config);
		return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), (Object) getConfiguredJSONArray());
	}


	@Override
	public List<?> getConfiguredJSONArray() {
		return config;
	}


	@Override
	public void ensureCombinationIsAllowed(final Operator other)
		throws PolicyViolationException {

		if (DefaultOperator.NAME.equals(other.getOperatorName())) {
			return;
		}

		if (EssentialOperator.NAME.equals(other.getOperatorName())) {
			return;
		}

		if (SubsetOfOperator.NAME.equals(other.getOperatorName())) {
			// The values of "add" MUST be a subset of the values of "subset_of"
			SubsetOfOperator subsetOf = (SubsetOfOperator) other;
			if (Utils.isSubset(getConfiguredJSONArray(), subsetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("This combination with subset_of is not allowed: The values of add must be a subset of the values of subset_of");
		}

		if (SupersetOfOperator.NAME.equals(other.getOperatorName())) {
			// The values of "add" MUST be a superset of the values of "superset_of"
			SupersetOfOperator supersetOf = (SupersetOfOperator) other;
			if (Utils.isSuperset(getConfiguredJSONArray(), supersetOf.getConfiguredJSONArray())) {
				return;
			}
			throw new PolicyViolationException("This combination with subset_of is not allowed: The values of add must be a superset of the values of superset_of");
		}

		throw new PolicyViolationException("Combination with " + other.getOperatorName() + " is not allowed");
	}


	@Override
	public Operator mergeSubordinate(final Operator other)
		throws PolicyViolationException {
		
		AddOperator otherTyped = Utils.castForMerge(other, AddOperator.class);

                List<Object> union = new LinkedList<>(getConfiguredJSONArray());
		for (Object item: otherTyped.getConfiguredJSONArray()) {
			if (! union.contains(item)) {
				union.add(item);
			}
		}
		
		return AddOperator.create(union);
	}


	@Override
	public Object apply(final Object value)
		throws PolicyViolationException {

		Utils.ensureOperatorIsConfigured(config);

		if (value == null) {
			// Init and return the value
			return Collections.unmodifiableList(new LinkedList<>(config));
		}

		List<?> list;
		try {
			list = JSONUtils.toList(value);
		} catch (ParseException e) {
			throw new PolicyViolationException("Unsupported type");
		}

		List<Object> result = new LinkedList<>(list);
		for (Object item: config) {
			if (! list.contains(item)) {
				result.add(item);
			}
		}

		return Collections.unmodifiableList(result);
	}
}
