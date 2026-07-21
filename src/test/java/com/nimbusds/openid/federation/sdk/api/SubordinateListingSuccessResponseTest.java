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
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import net.minidev.json.JSONArray;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateListingSuccessResponseTest {


        static final List<EntityID> ENTITY_IDS = Collections.unmodifiableList(Arrays.asList(
                new EntityID("https://ntnu.andreas.labs.uninett.no/"),
                new EntityID("https://blackboard.ntnu.no/openid/callback"),
                new EntityID("https://serviceprovider.andreas.labs.uninett.no/application17")
        ));


        @Test
        void lifeCycle()
                throws Exception {

                EntityListingSuccessResponse response = new EntityListingSuccessResponse(ENTITY_IDS);
                assertEquals(ENTITY_IDS, response.getEntityIDs());
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8", httpResponse.getEntityContentType().toString());
                JSONArray jsonArray = httpResponse.getBodyAsJSONArray();
                assertEquals(ENTITY_IDS.get(0).getValue(), jsonArray.get(0));
                assertEquals(ENTITY_IDS.get(1).getValue(), jsonArray.get(1));
                assertEquals(ENTITY_IDS.get(2).getValue(), jsonArray.get(2));
                assertEquals(3, jsonArray.size());

                response = EntityListingSuccessResponse.parse(httpResponse);
                assertEquals(ENTITY_IDS, response.getEntityIDs());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void lifeCycleEmptyList()
                throws Exception {

                EntityListingSuccessResponse response = new EntityListingSuccessResponse(Collections.emptyList());
                assertTrue(response.getEntityIDs().isEmpty());
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8", httpResponse.getEntityContentType().toString());
                assertTrue(httpResponse.getBodyAsJSONArray().isEmpty());

                response = EntityListingSuccessResponse.parse(httpResponse);
                assertTrue(response.getEntityIDs().isEmpty());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void parseRejectNotOK() {

                try {
                        EntityListingSuccessResponse.parse(new HTTPResponse(400));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code 400, must be [200]", e.getMessage());
                }
        }


        @Test
        void parseNoContentType() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setBody("[]");
                try {
                        EntityListingSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing HTTP Content-Type header", e.getMessage());
                }
        }


        @Test
        void parseInvalidContentType() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JWT);
                httpResponse.setBody("[]");
                try {
                        EntityListingSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/json or have the +json suffix, received application/jwt", e.getMessage());
                }
        }


        @Test
        void parseIllegalBody() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                httpResponse.setBody("{}");
                try {
                        EntityListingSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The JSON entity is not an array", e.getMessage());
                }
        }
}
