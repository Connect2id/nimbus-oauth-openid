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


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.ResolvedEntityStatement;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class ResolveEntityResponseTest {


        @Test
        void parseSuccess()
                throws Exception {

                ResolvedEntityStatement statement = ResolveEntitySuccessResponseTest.createSampleResolveStatement();
                ResolveEntitySuccessResponse response = new ResolveEntitySuccessResponse(statement);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = ResolveEntityResponse.parse(httpResponse).toSuccessResponse();
                assertEquals(statement.getSignedJWT().serialize(), response.getStatement().getSignedJWT().serialize());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void parseError()
                throws Exception {

                ErrorObject error = new ErrorObject(
                        "invalid_request",
                        "Missing required iss (issuer) request parameter")
                        .setHTTPStatusCode(400);

                ResolveEntityErrorResponse response = new ResolveEntityErrorResponse(error);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = ResolveEntityResponse.parse(httpResponse).toErrorResponse();
                assertEquals(error.toJSONObject(), response.getErrorObject().toJSONObject());
                assertFalse(response.indicatesSuccess());
        }


        @Test
        void parseNullHTTPResponse()
                throws Exception {
                assertThrows(NullPointerException.class, ()->

                        ResolveEntityResponse.parse(null));
        }


        @Test
        void successResponseToErrorResponse() {
                ResolvedEntityStatement statement = ResolveEntitySuccessResponseTest.createSampleResolveStatement();
                ResolveEntitySuccessResponse response = new ResolveEntitySuccessResponse(statement);
                assertThrows(ClassCastException.class, ()->
                        response.toErrorResponse());
        }


        @Test
        void errorResponseToSuccessResponse() {
                ErrorObject error = new ErrorObject(
                        "invalid_request",
                        "Missing required iss (issuer) request parameter")
                        .setHTTPStatusCode(400);
                ResolveEntityErrorResponse response = new ResolveEntityErrorResponse(error);
                assertThrows(ClassCastException.class, ()->
                        response.toSuccessResponse());
        }


        @Test
        void parseErrorWithDifferentStatusCode()
                throws Exception {

                ErrorObject error = new ErrorObject(
                        "server_error",
                        "Internal server error")
                        .setHTTPStatusCode(500);

                ResolveEntityErrorResponse response = new ResolveEntityErrorResponse(error);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = ResolveEntityResponse.parse(httpResponse).toErrorResponse();
                assertEquals("server_error", response.getErrorObject().getCode());
                assertEquals("Internal server error", response.getErrorObject().getDescription());
                assertEquals(500, response.getErrorObject().getHTTPStatusCode());
                assertFalse(response.indicatesSuccess());
        }


        @Test
        void parseInvalidContentType() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JWT);
                httpResponse.setBody(ResolveEntitySuccessResponseTest.createSampleResolveStatement().getSignedJWT().serialize());

                try {
                        ResolveEntityResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/resolve-response+jwt, received application/jwt", e.getMessage());
                }
        }


        @Test
        void parseInvalidJWTResponse() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ResolvedEntityStatement.CONTENT_TYPE);
                httpResponse.setBody("--invalid--jwt--");

                try {
                        ResolveEntityResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWT serialization: Missing dot delimiter(s)", e.getMessage());
                }
        }
}
