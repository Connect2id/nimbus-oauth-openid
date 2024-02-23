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
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ActionType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.StringListConfigurable;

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
public class AddOperator implements Operator, StringListConfigurable {
	
	
	public static final OperatorName NAME = new OperatorName("add");


	/**
	 * Creates a new {@code add} operator with the specified configuration.
	 *
	 * @param value The configured value. Must not be {@code null}.
	 *
	 * @return The new operator.
	 */
	public static AddOperator create(final List<String> value) {
		AddOperator add = new AddOperator();
		add.configure(value);
		return add;
	}


	private List<String> config;
	
	
	@Override
	public OperatorName getOperatorName() {
		return NAME;
	}


	@Override
	public Set<ActionType> getActionTypes() {
		return Collections.singleton(ActionType.MODIFIER);
	}

	@Override
	public void configure(final List<String> value) {
		this.config = Collections.unmodifiableList(value);
	}
	
	
	@Override
	public void parseConfiguration(final Object jsonEntity)
		throws ParseException {
		try {
			configure(JSONUtils.toStringList(jsonEntity));
		} catch (ParseException e) {
			throw new ParseException("Illegal add operator configuration");
		}
	}
	
	
	@Override
	public Map.Entry<String,Object> toJSONObjectEntry() {
		Utils.ensureOperatorIsConfigured(config);
		return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), (Object) getConfiguredStringList());
	}


	@Override
	public List<String> getConfiguredStringList() {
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
			if (Utils.isSubset(getConfiguredStringList(), subsetOf.getConfiguredStringList())) {
				return;
			}
			throw new PolicyViolationException("This combination with subset_of is not allowed: The values of add must be a subset of the values of subset_of");
		}

		if (SupersetOfOperator.NAME.equals(other.getOperatorName())) {
			// The values of "add" MUST be a superset of the values of "superset_of"
			SupersetOfOperator supersetOf = (SupersetOfOperator) other;
			if (Utils.isSuperset(getConfiguredStringList(), supersetOf.getConfiguredStringList())) {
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

                List<String> union = new LinkedList<>(getConfiguredStringList());
		for (String s: otherTyped.getConfiguredStringList()) {
			if (! union.contains(s)) {
				union.add(s);
			}
		}
		
		AddOperator merged = new AddOperator();
		merged.configure(union);
		return merged;
	}


	@Override
	public Object apply(final Object value)
		throws PolicyViolationException {

		Utils.ensureOperatorIsConfigured(config);

		if (value == null) {
			// Init and return the value
			return Collections.unmodifiableList(new LinkedList<>(config));
		}

		List<String> stringListValue;
		try {
			stringListValue = JSONUtils.toStringList(value);
		} catch (ParseException e) {
			throw new PolicyViolationException("Unsupported type");
		}

		List<String> result = new LinkedList<>(stringListValue);
		for (String s: config) {
			if (! stringListValue.contains(s)) {
				result.add(s);
			}
		}

		return Collections.unmodifiableList(result);
	}
}
