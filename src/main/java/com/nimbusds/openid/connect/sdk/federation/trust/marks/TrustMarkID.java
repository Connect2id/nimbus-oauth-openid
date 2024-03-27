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

package com.nimbusds.openid.connect.sdk.federation.trust.marks;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import net.jcip.annotations.Immutable;


/**
 * Trust mark ID.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public class TrustMarkID extends Identifier {


        private static final long serialVersionUID = 5252564826495234031L;


        /**
         * Creates a new trust mark ID with the specified value.
         *
         * @param value The value. Must not be {@code null} or blank string.
         */
        public TrustMarkID(final String value) {
                super(value);
        }


        @Override
        public boolean equals(final Object object) {

                return object instanceof TrustMarkID &&
                        this.toString().equals(object.toString());
        }


        /**
         * Parses a trust mark ID from the specified string.
         *
         * @param value The string value.
         *
         * @return The trust mark ID.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkID parse(final String value)
                throws ParseException {
                try {
                        return new TrustMarkID(value);
                } catch (IllegalArgumentException e) {
                        throw new ParseException(e.getMessage());
                }
        }


        /**
         * Parses a trust mark ID from the specified string.
         *
         * @param value The string value.
         *
         * @return The trust mark ID, {@code null} if the string is
         *         {@code null} or blank.
         */
        public static TrustMarkID parseOptional(final String value) {
                return StringUtils.isNotBlank(value) ? new TrustMarkID(value) : null;
        }
}
