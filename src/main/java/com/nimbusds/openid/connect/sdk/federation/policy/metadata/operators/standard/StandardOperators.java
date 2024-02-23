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

import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;


/**
 * The standard metadata parameter policy operators specified in OpenID
 * Federation 1.0.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public final class StandardOperators {


        /**
         * The operator names, in the order they must be processed.
         */
        public static final List<OperatorName> NAMES_IN_PROCESSING_ORDER = Collections.unmodifiableList(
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


        private StandardOperators() {}
}
