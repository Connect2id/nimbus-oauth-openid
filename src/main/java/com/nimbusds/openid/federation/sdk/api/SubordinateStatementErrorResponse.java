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


import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Subordinate statement error response.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.1.2.
 * </ul>
 */
@Immutable
public class SubordinateStatementErrorResponse extends SubordinateStatementResponse {


        /**
         * The federation API error.
         */
        private final ErrorObject error;


        /**
         * Creates a new subordinate statement error response.
         *
         * @param error The federation API error. Must not be {@code null}.
         */
        public SubordinateStatementErrorResponse(final ErrorObject error) {
                this.error = Objects.requireNonNull(error);
        }


        /**
         * Returns the federation API error.
         *
         * @return The federation API error.
         */
        public ErrorObject getErrorObject() {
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
         * Parses a subordinate statement error response from the specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The subordinate statement error response.
         *
         * @throws ParseException If parsing failed.
         */
        public static SubordinateStatementErrorResponse parse(final HTTPResponse httpResponse)
                throws ParseException {
                httpResponse.ensureStatusCodeNotOK();
                return new SubordinateStatementErrorResponse(ErrorObject.parse(httpResponse));
        }
}
