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
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Explicit client registration success response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Connect Federation 1.0, sections 12.2.3, 12.2.5.
 * </ul>
 */
@Immutable
public class ExplicitClientRegistrationSuccessResponse extends ExplicitClientRegistrationResponse {


        /**
         * The explicit client registration statement.
         */
        private final ExplicitClientRegistrationStatement statement;


        /**
         * Creates a new explicit client registration success response.
         *
         * @param statement The explicit client registration statement. Must
         *                  not be {@code null}.
         */
        public ExplicitClientRegistrationSuccessResponse(final ExplicitClientRegistrationStatement statement) {
                this.statement = Objects.requireNonNull(statement);
        }


        /**
         * Returns the explicit client registration statement.
         *
         * @return The explicit client registration statement.
         */
        public ExplicitClientRegistrationStatement getStatement() {
                return statement;
        }


        @Override
        public boolean indicatesSuccess() {
                return true;
        }


        @Override
        public HTTPResponse toHTTPResponse() {

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(ExplicitClientRegistrationStatement.CONTENT_TYPE);
                httpResponse.setBody(getStatement().getSignedJWT().serialize());
                return httpResponse;
        }


        /**
         * Parses an explicit client registration success response from the
         * specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The explicit client registration success response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExplicitClientRegistrationSuccessResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                httpResponse.ensureStatusCode(HTTPResponse.SC_OK);
                httpResponse.ensureEntityContentType(ExplicitClientRegistrationStatement.CONTENT_TYPE);
                return new ExplicitClientRegistrationSuccessResponse(
                        ExplicitClientRegistrationStatement.parse(httpResponse.getBodyAsSignedJWT())
                );
        }
}
