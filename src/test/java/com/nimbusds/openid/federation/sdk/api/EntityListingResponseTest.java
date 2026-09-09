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
import org.junit.jupiter.api.Test;

import static com.nimbusds.openid.federation.sdk.api.SubordinateListingSuccessResponseTest.ENTITY_IDS;
import static org.junit.jupiter.api.Assertions.*;


class EntityListingResponseTest {


        @Test
        void parseSuccess()
                throws Exception {

                EntityListingSuccessResponse response = new EntityListingSuccessResponse(ENTITY_IDS);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = EntityListingResponse.parse(httpResponse).toSuccessResponse();
                assertEquals(ENTITY_IDS, response.getEntityIDs());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void unsupportedParameterError()
                throws Exception {

                ErrorObject error = new ErrorObject(
                        "unsupported_parameter",
                        "Unsupported parameter")
                        .setHTTPStatusCode(400);

                EntityListingErrorResponse response = new EntityListingErrorResponse(error);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = EntityListingResponse.parse(httpResponse).toErrorResponse();
                assertEquals(error.toJSONObject(), response.getErrorObject().toJSONObject());
                assertFalse(response.indicatesSuccess());

                assertEquals(OAuth2Error.UNSUPPORTED_PARAMETER, response.getErrorObject());
        }


        @Test
        void parseError()
                throws Exception {

                ErrorObject error = new ErrorObject(
                        "invalid_request",
                        "Invalid trust_marked request parameter")
                        .setHTTPStatusCode(400);

                EntityListingErrorResponse response = new EntityListingErrorResponse(error);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = EntityListingResponse.parse(httpResponse).toErrorResponse();
                assertEquals(error.toJSONObject(), response.getErrorObject().toJSONObject());
                assertFalse(response.indicatesSuccess());

                assertEquals(OAuth2Error.INVALID_REQUEST, response.getErrorObject());
        }
}
