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

package com.nimbusds.openid.federation.sdk.registration;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.api.FederationAPIError;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assertions.assertEquals;

class ExplicitClientRegistrationErrorResponseTest {


	@Test
	void lifeCycle() throws Exception {

                FederationAPIError error = new FederationAPIError(
                        "server_error",
                        "Server Error")
                        .withStatusCode(500);

                ExplicitClientRegistrationErrorResponse response = new ExplicitClientRegistrationErrorResponse(error);
                assertEquals(error, response.getErrorObject());
                assertFalse(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(500, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8", httpResponse.getEntityContentType().toString());
                assertEquals(error.toJSONObject(), httpResponse.getBodyAsJSONObject());

                response = ExplicitClientRegistrationErrorResponse.parse(httpResponse);
                assertEquals(error, response.getErrorObject());
                assertFalse(response.indicatesSuccess());
        }


	@Test
	void rejectHTTPSuccess() {

                try {
                        ExplicitClientRegistrationErrorResponse.parse(new HTTPResponse(200));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code, must not be 200 (OK)", e.getMessage());
                }
        }


	@Test
	void noErrorObject() throws Exception {

                ExplicitClientRegistrationErrorResponse response = ExplicitClientRegistrationErrorResponse.parse(new HTTPResponse(400));
                FederationAPIError error = response.getErrorObject();
                assertEquals(400, error.getHTTPStatusCode());
                assertNull(error.getDescription());
                assertNull(error.getCode());
        }


	@Test
	void rejectNullErrorObject() {

                try {
                        new ExplicitClientRegistrationErrorResponse(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }
}