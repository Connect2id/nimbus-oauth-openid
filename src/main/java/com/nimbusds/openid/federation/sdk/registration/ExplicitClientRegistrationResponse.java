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

package com.nimbusds.openid.federation.sdk.registration;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.Response;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;


/**
 * Explicit client registration response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Connect Federation 1.0, sections 12.2.3, 12.2.4, 12.2.5.
 * </ul>
 */
public abstract class ExplicitClientRegistrationResponse implements Response {


        /**
         * Casts this response to an explicit client registration success
         * response.
         *
         * @return The explicit client registration success response.
         */
        public ExplicitClientRegistrationSuccessResponse toSuccessResponse() {
                return (ExplicitClientRegistrationSuccessResponse)this;
        }


        /**
         * Casts this response to an explicit client registration error
         * response.
         *
         * @return The explicit client registration error response.
         */
        public ExplicitClientRegistrationErrorResponse toErrorResponse() {
                return (ExplicitClientRegistrationErrorResponse)this;
        }


        /**
         * Parses an explicit client registration response from the specified
         * HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The explicit client registration response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExplicitClientRegistrationResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                if (httpResponse.indicatesSuccess()) {
                        return ExplicitClientRegistrationSuccessResponse.parse(httpResponse);
                } else {
                        return ExplicitClientRegistrationErrorResponse.parse(httpResponse);
                }
        }
}
