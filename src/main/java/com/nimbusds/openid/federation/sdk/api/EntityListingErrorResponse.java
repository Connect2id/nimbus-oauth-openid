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
 * Entity listing error response. Intended for subordinate entity and trustmarked entity listing
 * responses.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, sections 8.2.2, 8.5.2.
 * </ul>
 */
@Immutable
public class EntityListingErrorResponse extends EntityListingResponse {


        /**
         * The federation API error.
         */
        private final ErrorObject error;


        /**
         * Creates a new entity listing error response.
         *
         * @param error The federation API error. Must not be {@code null}.
         */
        public EntityListingErrorResponse(final ErrorObject error) {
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
         * Parses an entity listing error response from the specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The entity listing error response.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityListingErrorResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                httpResponse.ensureStatusCodeNotOK();
                return new EntityListingErrorResponse(ErrorObject.parse(httpResponse));
        }
}
