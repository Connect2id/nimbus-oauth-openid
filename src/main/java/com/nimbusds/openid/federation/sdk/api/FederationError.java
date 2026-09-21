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
import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;


/**
 * OpenID Federation 1.0 specific errors.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.9.
 * </ul>
 */
public final class FederationError {


        // Error codes from the IANA "OAuth Extensions Error Registry" reused by
        // OpenID Federation 1.0, referenced from OAuth2Error


        /**
         * The request is incomplete or does not comply with current
         * specifications.
         */
        public static final ErrorObject INVALID_REQUEST = OAuth2Error.INVALID_REQUEST;


        /**
         * The client cannot be authorised or is not a valid participant of the
         * federation.
         */
        public static final ErrorObject INVALID_CLIENT = OAuth2Error.INVALID_CLIENT;


        /**
         * The server does not support the requested parameter.
         */
        public static final ErrorObject UNSUPPORTED_PARAMETER = OAuth2Error.UNSUPPORTED_PARAMETER;


        /**
         * The server encountered an unexpected condition that prevented it from
         * fulfilling the request.
         */
        public static final ErrorObject SERVER_ERROR = OAuth2Error.SERVER_ERROR;


        /**
         * The server hosting the federation endpoint is currently unable to
         * handle the request due to temporary overloading or maintenance.
         */
        public static final ErrorObject TEMPORARILY_UNAVAILABLE = OAuth2Error.TEMPORARILY_UNAVAILABLE;


        // Error codes defined by OpenID Federation 1.0, section 8.9


        /**
         * The endpoint cannot serve the requested issuer.
         */
        public static final ErrorObject INVALID_ISSUER = new ErrorObject(
                "invalid_issuer",
                "The endpoint cannot serve the requested issuer",
                HTTPResponse.SC_NOT_FOUND);


        /**
         * The endpoint cannot serve the requested subject.
         */
        public static final ErrorObject INVALID_SUBJECT = new ErrorObject(
                "invalid_subject",
                "The endpoint cannot serve the requested subject",
                HTTPResponse.SC_NOT_FOUND);


        /**
         * The trust anchor cannot be found or used.
         */
        public static final ErrorObject INVALID_TRUST_ANCHOR = new ErrorObject(
                "invalid_trust_anchor",
                "The trust anchor cannot be found or used",
                HTTPResponse.SC_NOT_FOUND);


        /**
         * The trust chain cannot be validated.
         */
        public static final ErrorObject INVALID_TRUST_CHAIN = new ErrorObject(
                "invalid_trust_chain",
                "The trust chain cannot be validated",
                HTTPResponse.SC_BAD_REQUEST);


        /**
         * Metadata or metadata policy values are invalid or conflict.
         */
        public static final ErrorObject INVALID_METADATA = new ErrorObject(
                "invalid_metadata",
                "Metadata or metadata policy values are invalid or conflict",
                HTTPResponse.SC_BAD_REQUEST);


        /**
         * The requested entity identifier cannot be found.
         */
        public static final ErrorObject NOT_FOUND = new ErrorObject(
                "not_found",
                "The requested entity identifier cannot be found",
                HTTPResponse.SC_NOT_FOUND);


        // Error codes defined by OpenID Federation Extended Subordinate Listing
        // 1.0, section 3.2


        /**
         * The opaque pagination pointer ({@code from}) is unknown to the server.
         */
        public static final ErrorObject PAGE_NOT_FOUND = new ErrorObject(
                "page_not_found",
                "The requested page cannot be found",
                HTTPResponse.SC_NOT_FOUND);


        /**
         * Prevents public instantiation.
         */
        private FederationError() {
        }
}
