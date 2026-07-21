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


import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.ErrorResponse;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;

import java.util.Objects;


/**
 * Federation entity configuration error response.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 9.2.
 * </ul>
 */
public class EntityConfigurationErrorResponse extends EntityConfigurationResponse implements ErrorResponse {


        /**
         * The error.
         */
        private final ErrorObject error;


        /**
         * Creates a new federation entity configuration error response.
         *
         * @param error The error. Must not be {@code null}.
         */
        public EntityConfigurationErrorResponse(final ErrorObject error) {
                this.error = Objects.requireNonNull(error);
        }


        @Override
        public boolean indicatesSuccess() {
                return false;
        }


        @Override
        public ErrorObject getErrorObject() {
                return error;
        }


        @Override
        public HTTPResponse toHTTPResponse() {
                return getErrorObject().toHTTPResponse();
        }


        /**
         * Parses a federation entity configuration error response from the specified HTTP
         * response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The federation entity configuration error response.
         *
         * @throws ParseException If the HTTP response couldn't be parsed to a federation entity
         *                        configuration error response.
         */
        public static EntityConfigurationErrorResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                httpResponse.ensureStatusCodeNotOK();
                return new EntityConfigurationErrorResponse(ErrorObject.parse(httpResponse));
        }
}
