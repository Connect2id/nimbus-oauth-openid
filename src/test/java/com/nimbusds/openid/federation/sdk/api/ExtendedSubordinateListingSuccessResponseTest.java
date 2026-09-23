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
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class ExtendedSubordinateListingSuccessResponseTest {


        @Test
        void lifeCycle()
                throws Exception {

                SubordinateStatement ss =
                        SubordinateStatementSuccessResponseTest.createSignedSubordinateStatement();
                        
                Date registered = DateUtils.fromSecondsSinceEpoch(1_600_000_000L);

                List<SubordinateRecord> entries = Arrays.asList(
                        new SubordinateRecord(new EntityID("https://op1.example.com")),
                        new SubordinateRecord(
                                new EntityID("https://op2.example.com"),
                                ss, registered, null, null));

                ExtendedSubordinateListingSuccessResponse response =
                        new ExtendedSubordinateListingSuccessResponse(
                                entries, new SubordinateListingPageToken("page-2"));
                                
                assertEquals(entries, response.getImmediateSubordinates());
                assertEquals(new SubordinateListingPageToken("page-2"), response.getNext());
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8",
                        httpResponse.getEntityContentType().toString());

                response = ExtendedSubordinateListingSuccessResponse.parse(httpResponse);
                assertEquals(2, response.getImmediateSubordinates().size());
                SubordinateRecord record0 = response.getImmediateSubordinates().get(0);
                SubordinateRecord record1 = response.getImmediateSubordinates().get(1);
                assertEquals("https://op1.example.com", record0.getID().getValue());
                assertNull(record0.getSubordinateStatement());
                assertEquals("https://op2.example.com", record1.getID().getValue());

                assertEquals(ss.getSignedJWT().serialize(),
                        record1.getSubordinateStatement().getSignedJWT().getParsedString());

                assertEquals(registered, record1.getRegistrationTime());
                assertEquals(new SubordinateListingPageToken("page-2"), response.getNext());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void lifeCycleEmptyListNoNext()
                throws Exception {

                ExtendedSubordinateListingSuccessResponse response =
                        new ExtendedSubordinateListingSuccessResponse(Collections.emptyList());

                assertTrue(response.getImmediateSubordinates().isEmpty());
                assertNull(response.getNext());
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertFalse(httpResponse.getBodyAsJSONObject().containsKey("next"));

                response = ExtendedSubordinateListingSuccessResponse.parse(httpResponse);
                assertTrue(response.getImmediateSubordinates().isEmpty());
                assertNull(response.getNext());
        }


        @Test
        void lifeCyclePopulatedListNoNext()
                throws Exception {

                List<SubordinateRecord> entries = Collections.singletonList(
                        new SubordinateRecord(new EntityID("https://op1.example.com")));

                ExtendedSubordinateListingSuccessResponse response =
                        new ExtendedSubordinateListingSuccessResponse(entries);

                assertEquals(entries, response.getImmediateSubordinates());
                assertNull(response.getNext());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertFalse(httpResponse.getBodyAsJSONObject().containsKey("next"));

                response = ExtendedSubordinateListingSuccessResponse.parse(httpResponse);
                assertEquals(1, response.getImmediateSubordinates().size());

                assertEquals("https://op1.example.com",
                        response.getImmediateSubordinates().get(0).getID().getValue());

                assertNull(response.getNext());
        }


        @Test
        void lifeCycleEmptyListWithNext()
                throws Exception {

                ExtendedSubordinateListingSuccessResponse response =
                        new ExtendedSubordinateListingSuccessResponse(
                                Collections.emptyList(), new SubordinateListingPageToken("page-2"));
                                
                assertTrue(response.getImmediateSubordinates().isEmpty());
                assertEquals(new SubordinateListingPageToken("page-2"), response.getNext());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals("page-2", httpResponse.getBodyAsJSONObject().get("next"));

                response = ExtendedSubordinateListingSuccessResponse.parse(httpResponse);
                assertTrue(response.getImmediateSubordinates().isEmpty());
                assertEquals(new SubordinateListingPageToken("page-2"), response.getNext());
        }


        @Test
        void rejectNullList() {

                try {
                        new ExtendedSubordinateListingSuccessResponse(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void parseRejectNotOK() {

                try {
                        ExtendedSubordinateListingSuccessResponse.parse(new HTTPResponse(404));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code 404, must be [200]",
                                e.getMessage());
                }
        }


        @Test
        void parseMissingArray() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                httpResponse.setBody("{}");

                String expectedMessage =
                        "Missing JSON object member with key immediate_subordinate_entities";
                try {
                        ExtendedSubordinateListingSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals(expectedMessage, e.getMessage());
                }
        }


        @Test
        void parseRejectInvalidEntry() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                httpResponse.setBody("{\"immediate_subordinate_entities\":[{}]}");
                try {
                        ExtendedSubordinateListingSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key id", e.getMessage());
                }
        }
}
