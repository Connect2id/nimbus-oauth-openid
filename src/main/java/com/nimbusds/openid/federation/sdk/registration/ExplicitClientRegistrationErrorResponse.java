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
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.api.FederationAPIError;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Explicit client registration error response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 12.2.4.
 * </ul>
 */
@Immutable
public class ExplicitClientRegistrationErrorResponse extends ExplicitClientRegistrationResponse {


        /**
         * The federation API error.
         */
        private final FederationAPIError error;


        /**
         * Creates a new explicit client registration error response.
         *
         * @param error The federation API error. Must not be {@code null}.
         */
        public ExplicitClientRegistrationErrorResponse(final FederationAPIError error) {
                this.error = Objects.requireNonNull(error);
        }


        /**
         * Returns the federation API error.
         *
         * @return The federation API error.
         */
        public FederationAPIError getErrorObject() {
                return error;
        }


        @Override
        public boolean indicatesSuccess() {
                return false;
        }


        @Override
        public HTTPResponse toHTTPResponse() {
                return error.toHTTPResponse();
        }


        /**
         * Parses an explicit client registration error response from the
         * specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The explicit client registration error response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExplicitClientRegistrationErrorResponse parse(final HTTPResponse httpResponse)
                throws ParseException {
                httpResponse.ensureStatusCodeNotOK();
                return new ExplicitClientRegistrationErrorResponse(FederationAPIError.parse(httpResponse));
        }
}
