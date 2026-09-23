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
import com.nimbusds.oauth2.sdk.Response;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;


/**
 * Extended subordinate listing response.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation Extended Subordinate Listing 1.0, section 3.3.
 * </ul>
 */
public abstract class ExtendedSubordinateListingResponse implements Response {


        /**
         * Casts this response to an extended subordinate listing success
         * response.
         *
         * @return The extended subordinate listing success response.
         */
        public ExtendedSubordinateListingSuccessResponse toSuccessResponse() {
                return (ExtendedSubordinateListingSuccessResponse) this;
        }


        /**
         * Casts this response to an extended subordinate listing error response.
         *
         * @return The extended subordinate listing error response.
         */
        public ExtendedSubordinateListingErrorResponse toErrorResponse() {
                return (ExtendedSubordinateListingErrorResponse) this;
        }


        /**
         * Parses an extended subordinate listing response from the specified
         * HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The extended subordinate listing response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExtendedSubordinateListingResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                if (httpResponse.indicatesSuccess()) {
                        return ExtendedSubordinateListingSuccessResponse.parse(httpResponse);
                } else {
                        return ExtendedSubordinateListingErrorResponse.parse(httpResponse);
                }
        }
}
