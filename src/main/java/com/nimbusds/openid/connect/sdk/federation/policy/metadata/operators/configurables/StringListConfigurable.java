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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables;


import java.util.List;


/**
 * String list configuration.
 */
public interface StringListConfigurable extends Configurable {
	
	
	/**
	 * Configures.
	 *
	 * @param value The string list value. Must not be {@code null}.
	 */
	void configure(final List<String> value);
	
	
	/**
	 * Gets the configured string list.
	 *
	 * @return The string list value.
	 */
	List<String> getConfiguredStringList();
}
