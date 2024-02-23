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
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.BooleanConfigurable;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;

import java.util.AbstractMap;
import java.util.Collections;
import java.util.Map;
import java.util.Set;


/**
 * {@code essential} operator.
 *
 * <p>Example policy:
 *
 * <pre>
 * "tos_uri" : { "essential" : true }
 * </pre>
 *
 * <p>Input:
 *
 * <pre>
 * "tos_uri" : "https://example.com/terms-of-service.html"
 * </pre>
 *
 * <p>Result:
 *
 * <pre>
 * "tos_uri" : "https://example.com/terms-of-service.html"
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class EssentialOperator implements Operator, BooleanConfigurable {
	
	
	public static final OperatorName NAME = new OperatorName("essential");


	/**
	 * Creates a new {@code essential} operator with the specified
	 * configuration.
	 *
	 * @param value {@code true} if the metadata parameter is essential,
	 *              {@code false} if voluntary.
	 *
	 * @return The new operator.
	 */
	public static EssentialOperator create(final boolean value) {
		EssentialOperator essential = new EssentialOperator();
		essential.configure(value);
		return essential;
	}
	
	
	private boolean isEssential = false;
	
	
	@Override
	public OperatorName getOperatorName() {
		return NAME;
	}


	@Override
	public Set<ActionType> getActionTypes() {
		return Collections.singleton(ActionType.CHECK);
	}

	@Override
	public void configure(final boolean value) {
		this.isEssential = value;
	}
	
	
	@Override
	public void parseConfiguration(final Object jsonEntity)
		throws ParseException {

		try {
			configure(JSONUtils.toBoolean(jsonEntity));
		} catch (ParseException e) {
			throw new ParseException("Illegal essential operator configuration");
		}
	}
	
	
	@Override
	public Map.Entry<String,Object> toJSONObjectEntry() {
		return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), (Object) getConfiguredBoolean());
	}
	
	
	@Override
	public boolean getConfiguredBoolean() {
		return isEssential;
	}


	@Override
	public void ensureCombinationIsAllowed(final Operator other)
		throws PolicyViolationException {


	}


	@Override
	public Operator mergeSubordinate(final Operator other)
		throws PolicyViolationException {
		
		EssentialOperator otherTyped = Utils.castForMerge(other, EssentialOperator.class);

		EssentialOperator merged = new EssentialOperator();
		if (getConfiguredBoolean() == otherTyped.getConfiguredBoolean()) {
			// essential: true, true -> true
			// essential: false, false -> false
			merged.configure(getConfiguredBoolean());
			return merged;
		}
		if (! getConfiguredBoolean()) {
			// essential: false, true -> true
			// essential: false, false -> false
			merged.configure(otherTyped.getConfiguredBoolean());
			return merged;
		}

		// essential: true, false -> error
		throw new PolicyViolationException("Subordinate essential operator must not change the metadata parameter to voluntary");
	}
	
	
	@Override
	public Object apply(final Object value)
		throws PolicyViolationException {
	
		if (isEssential && value == null) {
			throw new PolicyViolationException("Essential metadata parameter not present");
		}
		
		return value;
	}
}
