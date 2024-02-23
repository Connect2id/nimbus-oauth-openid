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
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.ConfigurationType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util.Utils;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.StringListConfigurable;

import java.util.*;


/**
 * Abstract set based policy operation.
 */
abstract class AbstractSetBasedOperator implements Operator, StringListConfigurable {
	
	
	/**
	 * The configuration.
	 */
	protected Set<String> config;
	
	
	/**
	 * The configuration type.
	 */
	protected ConfigurationType configType;
	
	
	@Override
	public void configure(final List<String> value) {
		configType = ConfigurationType.STRING_ARRAY;
		config = Collections.unmodifiableSet(new LinkedHashSet<>(value));
	}
	
	
	@Override
	public void parseConfiguration(final Object jsonEntity)
		throws ParseException {

		try {
			configure(JSONUtils.toStringList(jsonEntity));
		} catch (ParseException e) {
			throw new ParseException("Illegal " + getOperatorName() + " operator configuration");
		}
	}


	@Override
	public Map.Entry<String, Object> toJSONObjectEntry() {
		Utils.ensureOperatorIsConfigured(configType);
		return new AbstractMap.SimpleImmutableEntry<>(getOperatorName().getValue(), (Object) getConfiguredStringList());
	}
	
	
	@Override
	public List<String> getConfiguredStringList() {
		return new LinkedList<>(config);
	}
}
