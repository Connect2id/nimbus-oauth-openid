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

package com.nimbusds.openid.federation.sdk.trust.marks;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import net.jcip.annotations.Immutable;


/**
 * Trust mark status.
 *
 * <p>Related specifications:
 *  *
 *  * <ul>
 *  *     <li>OpenID Federation 1.0, section 8.4.2.
 *  * </ul>
 */
@Immutable
public final class TrustMarkStatus extends Identifier {


        private static final long serialVersionUID = 1L;


        /**
         * Active trust mark status.
         */
        public static final TrustMarkStatus ACTIVE = new TrustMarkStatus("active");


        /**
         * Expired trust mark status.
         */
        public static final TrustMarkStatus EXPIRED = new TrustMarkStatus("expired");


        /**
         * Revoked trust mark status.
         */
        public static final TrustMarkStatus REVOKED = new TrustMarkStatus("revoked");


        /**
         * Invalid trust mark signature or other validation error status.
         */
        public static final TrustMarkStatus INVALID = new TrustMarkStatus("invalid");


        /**
         * Creates a new trust mark status with the specified value.
         *
         * @param value The value. Must not be {@code null} or blank string.
         */
        public TrustMarkStatus(final String value) {
                super(value);
        }


        @Override
        public boolean equals(final Object object) {

                return object instanceof TrustMarkStatus &&
                        this.toString().equals(object.toString());
        }


        /**
         * Parses a trust mark status from the specified string.
         *
         * @param value The string value.
         *
         * @return The trust mark status.
         *
         * @throws ParseException If parsing failed.
         */
        public static TrustMarkStatus parse(final String value)
                throws ParseException {

                if (ACTIVE.getValue().equals(value)) {
                        return ACTIVE;
                } else if (EXPIRED.getValue().equals(value)) {
                        return EXPIRED;
                } else if (REVOKED.getValue().equals(value)) {
                        return REVOKED;
                } else if (INVALID.getValue().equals(value)) {
                        return INVALID;
                } else {
                        try {
                                return new TrustMarkStatus(value);
                        } catch (IllegalArgumentException e) {
                                throw new ParseException(e.getMessage());
                        }
                }
        }
}
