/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import net.jcip.annotations.Immutable;


/**
 * Extended subordinate listing page token. An opaque pagination pointer,
 * returned as the {@code next} member of an
 * {@link ExtendedSubordinateListingSuccessResponse} and submitted back as the
 * {@code from} parameter of a subsequent
 * {@link ExtendedSubordinateListingRequest}.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation Extended Subordinate Listing 1.0, section 3.2.
 * </ul>
 */
@Immutable
public final class SubordinateListingPageToken extends Identifier {


        private static final long serialVersionUID = 6035086554403866931L;


        /**
         * Creates a new extended subordinate listing page token with the
         * specified value.
         *
         * @param value The token value. Must not be {@code null} or blank
         *              string.
         */
        public SubordinateListingPageToken(final String value) {
                super(value);
        }


        @Override
        public boolean equals(final Object object) {

                return object instanceof SubordinateListingPageToken &&
                        this.toString().equals(object.toString());
        }


        /**
         * Parses an extended subordinate listing page token from the specified
         * string.
         *
         * @param value The string value.
         *
         * @return The extended subordinate listing page token.
         *
         * @throws ParseException If parsing failed.
         */
        public static SubordinateListingPageToken parse(final String value)
                throws ParseException {
                try {
                        return new SubordinateListingPageToken(value);
                } catch (IllegalArgumentException e) {
                        throw new ParseException(e.getMessage(), e);
                }
        }
}
