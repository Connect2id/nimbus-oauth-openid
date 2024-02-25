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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators;


import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.StandardOperators;

import java.util.List;


/**
 * Policy operator factory.
 *
 * <p>To support non-standard metadata parameter policy operators override
 * {@link StandardOperators#processingOrder()} and
 * {@link StandardOperators#createForName}.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public interface OperatorFactory {


	/**
	 * Returns the processing order of the operators.
	 *
	 * @return The names of the operators, in the order they must be
	 *         processed.
	 */
	List<OperatorName> processingOrder();
	
	
	/**
	 * Creates a new operator instance for the specified name.
	 *
	 * @param name The operator name. Must not be {@code null}.
	 *
	 * @return The policy operator, {@code null} if not supported.
	 */
	Operator createForName(final OperatorName name);
}
