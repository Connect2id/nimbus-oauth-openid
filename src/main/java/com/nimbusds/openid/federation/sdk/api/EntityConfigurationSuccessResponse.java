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
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityStatement;

import java.util.Objects;


/**
 * Federation entity configuration success response.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 9.2.
 * </ul>
 */
public class EntityConfigurationSuccessResponse extends EntityConfigurationResponse {


        /**
         * The entity configuration.
         */
        private final EntityConfiguration entityConfiguration;


        /**
         * Creates a new federation entity configuration success response.
         *
         * @param entityConfiguration The entity configuration. Must not be {@code null}.
         */
        public EntityConfigurationSuccessResponse(final EntityConfiguration entityConfiguration) {

                this.entityConfiguration = Objects.requireNonNull(entityConfiguration);
        }


        /**
         * Returns the entity configuration. Signature or expiration validation is not performed.
         *
         * @return The entity configuration.
         */
        public EntityConfiguration getStatement() {

                return entityConfiguration;
        }


        @Override
        public boolean indicatesSuccess() {
                return true;
        }


        @Override
        public HTTPResponse toHTTPResponse() {

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(EntityStatement.CONTENT_TYPE);
                httpResponse.setBody(getStatement().getSignedJWT().serialize());
                return httpResponse;
        }


        /**
         * Parses a federation entity configuration success response from the specified HTTP
         * response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The federation entity configuration success response.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityConfigurationSuccessResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                httpResponse.ensureStatusCode(HTTPResponse.SC_OK);
                httpResponse.ensureEntityContentType(EntityStatement.CONTENT_TYPE);
                return new EntityConfigurationSuccessResponse(
                        EntityConfiguration.parse(httpResponse.getBodyAsSignedJWT())
                );
        }
}
