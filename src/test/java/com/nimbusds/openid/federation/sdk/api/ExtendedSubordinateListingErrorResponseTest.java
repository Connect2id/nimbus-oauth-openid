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


class ExtendedSubordinateListingErrorResponseTest {


        @Test
        void lifecycle()
                throws Exception {

                ErrorObject error = FederationError.PAGE_NOT_FOUND;

                ExtendedSubordinateListingErrorResponse response =
                        new ExtendedSubordinateListingErrorResponse(error);
                assertEquals(error, response.getErrorObject());
                assertFalse(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(404, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8",
                        httpResponse.getEntityContentType().toString());
                assertEquals(error.toJSONObject(), httpResponse.getBodyAsJSONObject());

                response = ExtendedSubordinateListingErrorResponse.parse(httpResponse);
                assertEquals(error.getCode(), response.getErrorObject().getCode());
                assertEquals(error.getDescription(), response.getErrorObject().getDescription());
                assertEquals(404, response.getErrorObject().getHTTPStatusCode());
                assertFalse(response.indicatesSuccess());
        }


        @Test
        void rejectNullErrorObject() {

                try {
                        new ExtendedSubordinateListingErrorResponse(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void parseRejectHTTPSuccess() {

                try {
                        ExtendedSubordinateListingErrorResponse.parse(new HTTPResponse(200));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code, must not be 200 (OK)",
                                e.getMessage());
                }
        }
}
