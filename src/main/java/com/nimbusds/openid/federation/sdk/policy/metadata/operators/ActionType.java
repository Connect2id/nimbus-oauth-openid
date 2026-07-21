/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2024, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators;


import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;


/**
 * Action type.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.
 * </ul>
 */
public enum ActionType {

        /**
         * Check.
         */
        CHECK,


        /**
         * Modify.
         */
        MODIFY;


        /**
         * Immutable set of both {@link #CHECK} and {@link #MODIFY}.
         */
        public static final Set<ActionType> BOTH = Collections.unmodifiableSet(
                new HashSet<>(Arrays.asList(CHECK, MODIFY))
        );
}
