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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.Response;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;


/**
 * Resolve entity response.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.3.2.
 * </ul>
 */
public abstract class ResolveEntityResponse implements Response {


        /**
         * Casts this response to a resolve entity success response.
         *
         * @return The resolve entity success response.
         */
        public ResolveEntitySuccessResponse toSuccessResponse() {
                return (ResolveEntitySuccessResponse)this;
        }


        /**
         * Casts this response to a resolve entity error response.
         *
         * @return The resolve entity error response.
         */
        public ResolveEntityErrorResponse toErrorResponse() {
                return (ResolveEntityErrorResponse)this;
        }


        /**
         * Parses a resolve entity response from the specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The resolve entity response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ResolveEntityResponse parse(final HTTPResponse httpResponse)
                throws ParseException {
                if (httpResponse.indicatesSuccess()) {
                        return ResolveEntitySuccessResponse.parse(httpResponse);
                } else {
                        return ResolveEntityErrorResponse.parse(httpResponse);
                }
        }
}
