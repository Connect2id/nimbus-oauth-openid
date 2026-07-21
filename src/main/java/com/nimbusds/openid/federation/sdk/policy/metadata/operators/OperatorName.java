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


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import net.jcip.annotations.Immutable;


/**
 * Policy operator name.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 6.1.3.
 * </ul>
 */
@Immutable
public final class OperatorName extends Identifier {


        private static final long serialVersionUID = 1496506482155366452L;


        /**
         * Creates a new policy operator name.
         *
         * @param name The policy operator name.
         */
        public OperatorName(final String name) {
                super(name);
        }


        @Override
        public boolean equals(final Object object) {

                return object instanceof OperatorName &&
                        this.toString().equals(object.toString());
        }


        /**
         * Parses an operator name from the specified string.
         *
         * @param value The string value. Must not be {@code null}.
         *
         * @return The operator name.
         *
         * @throws ParseException If parsing failed.
         */
        public static OperatorName parse(final String value)
                throws ParseException {
                try {
                        return new OperatorName(value);
                } catch (IllegalArgumentException e) {
                        throw new ParseException(e.getMessage());
                }
        }
}
