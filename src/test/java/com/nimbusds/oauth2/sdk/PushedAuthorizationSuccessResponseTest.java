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
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.*;


class PushedAuthorizationSuccessResponseTest {


        @Test
        void lifeCycle()
                throws Exception {

                // https://tools.ietf.org/html/rfc6755
                URI requestURI = URI.create("urn:ietf:params:oauth:request_uri:tioteej8");
                long lifetime = 3600L;

                PushedAuthorizationSuccessResponse response = new PushedAuthorizationSuccessResponse(requestURI, lifetime);
                assertEquals(requestURI, response.getRequestURI());
                assertEquals(lifetime, response.getLifetime());
                assertTrue(response.indicatesSuccess());

                JSONObject jsonObject = response.toJSONObject();
                assertEquals(requestURI.toString(), jsonObject.get("request_uri"));
                assertEquals(lifetime, jsonObject.get("expires_in"));
                assertEquals(2, jsonObject.size());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(201, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON.toString(), httpResponse.getEntityContentType().toString());
                jsonObject = response.toJSONObject();
                assertEquals(requestURI.toString(), jsonObject.get("request_uri"));
                assertEquals(lifetime, jsonObject.get("expires_in"));
                assertEquals(2, jsonObject.size());

                response = PushedAuthorizationSuccessResponse.parse(jsonObject);
                assertEquals(requestURI, response.getRequestURI());
                assertEquals(lifetime, response.getLifetime());
        }


        @Test
        void rejectNullRequestURI() {

                try {
                        new PushedAuthorizationSuccessResponse(null, 3600);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void rejectNonPositiveLifetime() {

                try {
                        new PushedAuthorizationSuccessResponse(URI.create("urn:ietf:params:oauth:request_uri:tioteej8"), 0L);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The request lifetime must be a positive integer", e.getMessage());
                }

                try {
                        new PushedAuthorizationSuccessResponse(URI.create("urn:ietf:params:oauth:request_uri:tioteej8"), -1L);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The request lifetime must be a positive integer", e.getMessage());
                }
        }


        @Test
        void parseMissingRequestURI() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("expires_in", 3600L);
                try {
                        PushedAuthorizationSuccessResponse.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key request_uri", e.getMessage());
                }
        }


        @Test
        void parseMissingLifetime() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("request_uri", "urn:ietf:params:oauth:request_uri:tioteej8");
                try {
                        PushedAuthorizationSuccessResponse.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key expires_in", e.getMessage());
                }
        }


        @Test
        void parseInvalidRequestURIType() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("request_uri", 12345);
                jsonObject.put("expires_in", 3600L);
                try {
                        PushedAuthorizationSuccessResponse.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected type of JSON object member with key request_uri", e.getMessage());
                }
        }


        @Test
        void parseInvalidExpiresInType() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("request_uri", "urn:ietf:params:oauth:request_uri:tioteej8");
                jsonObject.put("expires_in", "invalid");
                try {
                        PushedAuthorizationSuccessResponse.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected type of JSON object member with key expires_in", e.getMessage());
                }
        }


        @Test
        void parseFromHTTPResponse()
                throws Exception {

                URI requestURI = URI.create("urn:ietf:params:oauth:request_uri:tioteej8");
                long lifetime = 3600L;

                PushedAuthorizationSuccessResponse response = new PushedAuthorizationSuccessResponse(requestURI, lifetime);
                HTTPResponse httpResponse = response.toHTTPResponse();

                PushedAuthorizationSuccessResponse parsed = PushedAuthorizationSuccessResponse.parse(httpResponse);
                assertEquals(requestURI, parsed.getRequestURI());
                assertEquals(lifetime, parsed.getLifetime());
                assertTrue(parsed.indicatesSuccess());
        }


        @Test
        void parseFromHTTPResponseWrongStatusCode() {

                HTTPResponse httpResponse = new HTTPResponse(204);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                JSONObject jsonObject = new JSONObject();
                jsonObject.put("request_uri", "urn:ietf:params:oauth:request_uri:tioteej8");
                jsonObject.put("expires_in", 3600L);
                httpResponse.setContent(jsonObject.toJSONString());

                try {
                        PushedAuthorizationSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertTrue(e.getMessage().contains("Unexpected HTTP status code"));
                }
        }


        @Test
        void parseZeroExpiresIn() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("request_uri", "urn:ietf:params:oauth:request_uri:tioteej8");
                jsonObject.put("expires_in", 0L);

                try {
                        PushedAuthorizationSuccessResponse.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The request lifetime must be a positive integer", e.getMessage());
                }
        }


        @Test
        void parseNegativeExpiresIn() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("request_uri", "urn:ietf:params:oauth:request_uri:tioteej8");
                jsonObject.put("expires_in", -100L);
                try {
                        PushedAuthorizationSuccessResponse.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key expires_in has negative value", e.getMessage());
                }
        }
}
