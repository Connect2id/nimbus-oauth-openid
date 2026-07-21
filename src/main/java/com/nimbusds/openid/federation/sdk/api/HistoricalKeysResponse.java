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
 * Historical keys response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.7.2.
 * </ul>
 */
public abstract class HistoricalKeysResponse implements Response {


        /**
         * Casts this response to a historical keys success response.
         *
         * @return The historical keys success response.
         */
        public HistoricalKeysSuccessResponse toSuccessResponse() {
                return (HistoricalKeysSuccessResponse) this;
        }


        /**
         * Casts this response to a historical keys error response.
         *
         * @return The historical keys error response.
         */
        public HistoricalKeysErrorResponse toErrorResponse() {
                return (HistoricalKeysErrorResponse) this;
        }


        /**
         * Parses a resolve response from the specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The historical keys response.
         *
         * @throws ParseException If parsing failed.
         */
        public static HistoricalKeysResponse parse(final HTTPResponse httpResponse)
                throws ParseException {
                if (httpResponse.indicatesSuccess()) {
                        return HistoricalKeysSuccessResponse.parse(httpResponse);
                } else {
                        return HistoricalKeysErrorResponse.parse(httpResponse);
                }
        }
}
