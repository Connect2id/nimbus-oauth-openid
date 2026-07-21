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
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.ResolvedEntityStatement;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Resolve entity success response.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.3.2.
 * </ul>
 */
@Immutable
public class ResolveEntitySuccessResponse extends ResolveEntityResponse {


        /**
         * The resolved entity statement.
         */
        private final ResolvedEntityStatement resolveStatement;


        /**
         * Creates a new resolve entity success response.
         *
         * @param statement The resolved entity statement. Must not be {@code null}.
         */
        public ResolveEntitySuccessResponse(final ResolvedEntityStatement statement) {
                this.resolveStatement = Objects.requireNonNull(statement);
        }


        /**
         * Returns the resolved entity statement. Signature or expiration validation is not
         * performed.
         *
         * @return The resolved entity statement.
         */
        public ResolvedEntityStatement getStatement() {
                return resolveStatement;
        }


        @Override
        public boolean indicatesSuccess() {
                return true;
        }


        @Override
        public HTTPResponse toHTTPResponse() {
                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(ResolvedEntityStatement.CONTENT_TYPE);
                httpResponse.setBody(getStatement().getSignedJWT().serialize());
                return httpResponse;
        }


        /**
         * Parses a resolve entity success response from the specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The resolve entity success response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ResolveEntitySuccessResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                httpResponse.ensureStatusCode(HTTPResponse.SC_OK);
                httpResponse.ensureEntityContentType(ResolvedEntityStatement.CONTENT_TYPE);
                return new ResolveEntitySuccessResponse(
                        ResolvedEntityStatement.parse(httpResponse.getBodyAsSignedJWT())
                );
        }
}
