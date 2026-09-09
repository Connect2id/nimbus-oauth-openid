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
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateStatementErrorResponseTest {


        @Test
        void lifeCycle()
                throws Exception {

                ErrorObject error = new ErrorObject(
                        "invalid_request",
                        "Missing required sub (subject) request parameter")
                        .setHTTPStatusCode(400);

                SubordinateStatementErrorResponse response = new SubordinateStatementErrorResponse(error);
                assertEquals(error, response.getErrorObject());
                assertFalse(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8", httpResponse.getEntityContentType().toString());
                assertEquals(error.toJSONObject(), httpResponse.getBodyAsJSONObject());

                response = SubordinateStatementErrorResponse.parse(httpResponse);
                assertEquals(error, response.getErrorObject());
                assertFalse(response.indicatesSuccess());
        }


        @Test
        void rejectHTTPSuccess() {

                try {
                        SubordinateStatementErrorResponse.parse(new HTTPResponse(200));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code, must not be 200 (OK)", e.getMessage());
                }
        }


        @Test
        void noErrorObject()
                throws Exception {

                SubordinateStatementErrorResponse response = SubordinateStatementErrorResponse.parse(new HTTPResponse(400));
                ErrorObject error = response.getErrorObject();
                assertEquals(400, error.getHTTPStatusCode());
                assertNull(error.getDescription());
                assertNull(error.getCode());
        }


        @Test
        void rejectNullErrorObject() {

                try {
                        new SubordinateStatementErrorResponse(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }
}
