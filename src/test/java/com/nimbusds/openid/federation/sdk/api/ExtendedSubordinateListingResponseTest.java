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


import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;


class ExtendedSubordinateListingResponseTest {


        @Test
        void parseSuccessResponse()
                throws Exception {

                SubordinateRecord record =
                        new SubordinateRecord(new EntityID("https://op.example.com"));

                ExtendedSubordinateListingSuccessResponse success =
                        new ExtendedSubordinateListingSuccessResponse(
                                Collections.singletonList(record),
                                new SubordinateListingPageToken("page-2"));

                HTTPResponse httpResponse = success.toHTTPResponse();

                ExtendedSubordinateListingResponse response =
                        ExtendedSubordinateListingResponse.parse(httpResponse);

                assertTrue(response.indicatesSuccess());
                assertInstanceOf(ExtendedSubordinateListingSuccessResponse.class, response);

                ExtendedSubordinateListingSuccessResponse parsed = response.toSuccessResponse();
                assertEquals(1, parsed.getImmediateSubordinates().size());

                assertEquals("https://op.example.com",
                        parsed.getImmediateSubordinates().get(0).getID().getValue());

                assertEquals(new SubordinateListingPageToken("page-2"), parsed.getNext());
        }


        @Test
        void parseErrorResponse()
                throws Exception {

                ExtendedSubordinateListingErrorResponse error =
                        new ExtendedSubordinateListingErrorResponse(FederationError.PAGE_NOT_FOUND);

                HTTPResponse httpResponse = error.toHTTPResponse();

                ExtendedSubordinateListingResponse response =
                        ExtendedSubordinateListingResponse.parse(httpResponse);

                assertFalse(response.indicatesSuccess());
                assertInstanceOf(ExtendedSubordinateListingErrorResponse.class, response);

                ExtendedSubordinateListingErrorResponse parsed = response.toErrorResponse();

                assertEquals(FederationError.PAGE_NOT_FOUND.getCode(),
                        parsed.getErrorObject().getCode());
                        
                assertEquals(404, parsed.getErrorObject().getHTTPStatusCode());
        }
}
