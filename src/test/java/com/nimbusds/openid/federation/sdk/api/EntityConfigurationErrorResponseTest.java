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
import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class EntityConfigurationErrorResponseTest {


        @Test
        void withErrorCode()
                throws Exception {

                ErrorObject errorObject = OAuth2Error.SERVER_ERROR;

                EntityConfigurationErrorResponse response = new EntityConfigurationErrorResponse(errorObject);
                assertFalse(response.indicatesSuccess());
                assertEquals(errorObject, response.getErrorObject());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(500, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());
                assertEquals(errorObject.toJSONObject(), httpResponse.getBodyAsJSONObject());

                response = EntityConfigurationResponse.parse(httpResponse).toErrorResponse();
                assertFalse(response.indicatesSuccess());
                assertEquals(errorObject, response.getErrorObject());
        }


        @Test
        void noErrorCode()
                throws Exception {

                ErrorObject errorObject = new ErrorObject(null);

                EntityConfigurationErrorResponse response = new EntityConfigurationErrorResponse(new ErrorObject(null));
                assertFalse(response.indicatesSuccess());
                assertEquals(errorObject, response.getErrorObject());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertNull(httpResponse.getEntityContentType());
                assertNull(httpResponse.getBody());

                response = EntityConfigurationResponse.parse(httpResponse).toErrorResponse();
                assertFalse(response.indicatesSuccess());
                assertEquals(errorObject, response.getErrorObject());
        }


        @Test
        void rejectHTTPSuccess() {

                try {
                        EntityConfigurationErrorResponse.parse(new HTTPResponse(200));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code, must not be 200 (OK)", e.getMessage());
                }
        }


        @Test
        void rejectNullErrorObject() {

                try {
                        new EntityConfigurationErrorResponse(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }
}
