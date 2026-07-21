/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.token.BearerTokenError;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the token introspection error class.
 */
class TokenIntrospectionErrorResponseTest {


        @Test
        void stdErrors() {

                assertTrue(TokenIntrospectionErrorResponse.getStandardErrors().contains(OAuth2Error.INVALID_REQUEST));
                assertTrue(TokenIntrospectionErrorResponse.getStandardErrors().contains(OAuth2Error.INVALID_CLIENT));

                assertTrue(TokenIntrospectionErrorResponse.getStandardErrors().contains(BearerTokenError.MISSING_TOKEN));
                assertTrue(TokenIntrospectionErrorResponse.getStandardErrors().contains(BearerTokenError.INVALID_REQUEST));
                assertTrue(TokenIntrospectionErrorResponse.getStandardErrors().contains(BearerTokenError.INVALID_TOKEN));
                assertTrue(TokenIntrospectionErrorResponse.getStandardErrors().contains(BearerTokenError.INSUFFICIENT_SCOPE));

                assertEquals(5, TokenIntrospectionErrorResponse.getStandardErrors().size());
        }


        @Test
        void noErrorObject() {

                TokenIntrospectionErrorResponse errorResponse = new TokenIntrospectionErrorResponse(null);
                assertFalse(errorResponse.indicatesSuccess());
                assertNull(errorResponse.getErrorObject());
                HTTPResponse httpResponse = errorResponse.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertNull(httpResponse.getEntityContentType());
                assertNull(httpResponse.getContent());
        }


        @Test
        void invalidClientAuth()
                throws Exception {

                TokenIntrospectionErrorResponse errorResponse = new TokenIntrospectionErrorResponse(OAuth2Error.INVALID_CLIENT);
                assertFalse(errorResponse.indicatesSuccess());
                assertEquals(OAuth2Error.INVALID_CLIENT, errorResponse.getErrorObject());

                HTTPResponse httpResponse = errorResponse.toHTTPResponse();

                assertEquals(401, httpResponse.getStatusCode());
                assertTrue(ContentType.APPLICATION_JSON.matches(httpResponse.getEntityContentType()));
                assertEquals(OAuth2Error.INVALID_CLIENT.getCode(), ErrorObject.parse(httpResponse.getContentAsJSONObject()).getCode());
                assertEquals(OAuth2Error.INVALID_CLIENT.getDescription(), ErrorObject.parse(httpResponse.getContentAsJSONObject()).getDescription());

                errorResponse = TokenIntrospectionErrorResponse.parse(httpResponse);

                assertFalse(errorResponse.indicatesSuccess());
                assertEquals(OAuth2Error.INVALID_CLIENT, errorResponse.getErrorObject());
        }


        @Test
        void invalidClientAuthz()
                throws Exception {

                TokenIntrospectionErrorResponse errorResponse = new TokenIntrospectionErrorResponse(BearerTokenError.INVALID_TOKEN);
                assertFalse(errorResponse.indicatesSuccess());
                assertEquals(BearerTokenError.INVALID_TOKEN, errorResponse.getErrorObject());

                HTTPResponse httpResponse = errorResponse.toHTTPResponse();

                assertEquals(401, httpResponse.getStatusCode());
                assertEquals(BearerTokenError.INVALID_TOKEN.toWWWAuthenticateHeader(), httpResponse.getWWWAuthenticate());
                assertTrue(ContentType.APPLICATION_JSON.matches(httpResponse.getEntityContentType()));
                assertEquals(BearerTokenError.INVALID_TOKEN.getCode(), ErrorObject.parse(httpResponse.getContentAsJSONObject()).getCode());
                assertEquals(BearerTokenError.INVALID_TOKEN.getDescription(), ErrorObject.parse(httpResponse.getContentAsJSONObject()).getDescription());

                errorResponse = TokenIntrospectionErrorResponse.parse(httpResponse);

                assertFalse(errorResponse.indicatesSuccess());
                assertEquals(BearerTokenError.INVALID_TOKEN, errorResponse.getErrorObject());
        }
}
