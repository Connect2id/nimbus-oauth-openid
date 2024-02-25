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


import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorFactory;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


/**
 * The standard policy operator factory.
 *
 * <p>Supports all standard OpenID Federation 1.0 policy operators:
 *
 * <ul>
 *     <li>{@link ValueOperator value}
 *     <li>{@link AddOperator add}
 *     <li>{@link DefaultOperator default}
 *     <li>{@link EssentialOperator essential}
 *     <li>{@link OneOfOperator one_of}
 *     <li>{@link SubsetOfOperator subset_of}
 *     <li>{@link SupersetOfOperator superset_of}
 * </ul>
 *
 * <p>Override the {@link #createForName} method to support additional
 * operators.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class StandardOperators implements OperatorFactory {


	/**
	 * An instance of this class.
	 */
	public static StandardOperators INSTANCE = new StandardOperators();


	/**
	 * The operator names, in the order they must be processed.
	 */
	private static final List<OperatorName> NAMES_IN_PROCESSING_ORDER = Collections.unmodifiableList(
		Arrays.asList(
			ValueOperator.NAME,
			AddOperator.NAME,
			DefaultOperator.NAME,
			OneOfOperator.NAME,
			SubsetOfOperator.NAME,
			SupersetOfOperator.NAME,
			EssentialOperator.NAME
		)
	);


	@Override
	public List<OperatorName> processingOrder() {
		return NAMES_IN_PROCESSING_ORDER;
	}


	@Override
	public Operator createForName(final OperatorName name) {

		if (ValueOperator.NAME.equals(name)) {
			return new ValueOperator();
		} else if (AddOperator.NAME.equals(name)) {
			return new AddOperator();
		} else if (DefaultOperator.NAME.equals(name)) {
			return new DefaultOperator();
		} else if (OneOfOperator.NAME.equals(name)) {
			return new OneOfOperator();
		} else if (SubsetOfOperator.NAME.equals(name)) {
			return new SubsetOfOperator();
		} else if (SupersetOfOperator.NAME.equals(name)) {
			return new SupersetOfOperator();
		} else if (EssentialOperator.NAME.equals(name)) {
			return new EssentialOperator();
		} else {
			return null;
		}
	}
}
