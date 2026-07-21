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
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class FederationAPIErrorTest {


        @Test
        void minimalConstructor() {

                String code = "invalid_request";
                String description = "Missing required iss (issuer) parameter";
                FederationAPIError error = new FederationAPIError(code, description);
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());

                JSONObject jsonObject = error.toJSONObject();
                assertEquals(code, jsonObject.get("error"));
                assertEquals(description, jsonObject.get("error_description"));
                assertEquals(2, jsonObject.size());

                error = FederationAPIError.parse(jsonObject);
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());

                HTTPResponse httpResponse = error.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());

                error = FederationAPIError.parse(httpResponse);
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(400, error.getHTTPStatusCode());
        }


        @Test
        void fullConstructor() {

                String code = "invalid_request";
                String description = "Missing required iss (issuer) parameter";
                FederationAPIError error = new FederationAPIError(code, description, 400);
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(400, error.getHTTPStatusCode());

                JSONObject jsonObject = error.toJSONObject();
                assertEquals(code, jsonObject.get("error"));
                assertEquals(description, jsonObject.get("error_description"));
                assertEquals(2, jsonObject.size());

                error = FederationAPIError.parse(jsonObject);
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());

                HTTPResponse httpResponse = error.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());

                error = FederationAPIError.parse(httpResponse);
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(400, error.getHTTPStatusCode());
        }


        @Test
        void withNullParams() {

                FederationAPIError error = new FederationAPIError(null, null);
                assertNull(error.getCode());
                assertNull(error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());

                JSONObject jsonObject = error.toJSONObject();
                assertTrue(jsonObject.isEmpty());

                error = FederationAPIError.parse(jsonObject);
                assertNull(error.getCode());
                assertNull(error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());

                HTTPResponse httpResponse = error.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertNull(httpResponse.getEntityContentType());
                assertNull(httpResponse.getContent());

                error = FederationAPIError.parse(httpResponse);
                assertNull(error.getCode());
                assertNull(error.getDescription());
                assertEquals(400, error.getHTTPStatusCode());
        }


        @Test
        void withHTTPStatusCode() {

                FederationAPIError error = new FederationAPIError("invalid_request", "Missing iss");
                assertEquals("invalid_request", error.getCode());
                assertEquals("Missing iss", error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());

                error = error.withStatusCode(400);
                assertEquals("invalid_request", error.getCode());
                assertEquals("Missing iss", error.getDescription());
                assertEquals(400, error.getHTTPStatusCode());

                HTTPResponse httpResponse = error.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());

                error = FederationAPIError.parse(httpResponse);
                assertEquals("invalid_request", error.getCode());
                assertEquals("Missing iss", error.getDescription());
                assertNull(error.getURI());
                assertEquals(400, error.getHTTPStatusCode());
        }


        @Test
        void parseHTTPResponseNoContent() {

                HTTPResponse httpResponse = new HTTPResponse(400);
                FederationAPIError error = FederationAPIError.parse(httpResponse);
                assertNull(error.getCode());
                assertNull(error.getDescription());
                assertEquals(400, error.getHTTPStatusCode());
        }


        @Test
        void withEmptyStrings() {

                FederationAPIError error = new FederationAPIError("", "");
                assertEquals("", error.getCode());
                assertEquals("", error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());

                JSONObject jsonObject = error.toJSONObject();
                assertEquals("", jsonObject.get("error"));
                assertEquals("", jsonObject.get("error_description"));
                assertEquals(2, jsonObject.size());

                error = FederationAPIError.parse(jsonObject);
                assertEquals("", error.getCode());
                assertEquals("", error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());
        }


        @Test
        void customStatusCode() {

                FederationAPIError error = new FederationAPIError("server_error", "Internal server error", 500);
                assertEquals("server_error", error.getCode());
                assertEquals("Internal server error", error.getDescription());
                assertEquals(500, error.getHTTPStatusCode());

                HTTPResponse httpResponse = error.toHTTPResponse();
                assertEquals(500, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());

                error = FederationAPIError.parse(httpResponse);
                assertEquals("server_error", error.getCode());
                assertEquals("Internal server error", error.getDescription());
                assertEquals(500, error.getHTTPStatusCode());
        }


        @Test
        void parseJSONWithExtraFields() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("error", "invalid_request");
                jsonObject.put("error_description", "Missing parameter");
                jsonObject.put("extra_field", "extra_value");
                jsonObject.put("another_field", 123);

                FederationAPIError error = FederationAPIError.parse(jsonObject);
                assertEquals("invalid_request", error.getCode());
                assertEquals("Missing parameter", error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());
        }


        @Test
        void withOnlyCode() {

                FederationAPIError error = new FederationAPIError("invalid_request", null);
                assertEquals("invalid_request", error.getCode());
                assertNull(error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());

                JSONObject jsonObject = error.toJSONObject();
                assertEquals("invalid_request", jsonObject.get("error"));
                assertFalse(jsonObject.containsKey("error_description"));
                assertEquals(1, jsonObject.size());

                HTTPResponse httpResponse = error.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());

                error = FederationAPIError.parse(httpResponse);
                assertEquals("invalid_request", error.getCode());
                assertNull(error.getDescription());
                assertEquals(400, error.getHTTPStatusCode());
        }


        @Test
        void withOnlyDescription() {

                FederationAPIError error = new FederationAPIError(null, "Missing parameter");
                assertNull(error.getCode());
                assertEquals("Missing parameter", error.getDescription());
                assertEquals(0, error.getHTTPStatusCode());

                JSONObject jsonObject = error.toJSONObject();
                assertFalse(jsonObject.containsKey("error"));
                assertEquals("Missing parameter", jsonObject.get("error_description"));
                assertEquals(1, jsonObject.size());

                HTTPResponse httpResponse = error.toHTTPResponse();
                assertEquals(400, httpResponse.getStatusCode());
                assertNull(httpResponse.getEntityContentType());

                error = FederationAPIError.parse(httpResponse);
                assertNull(error.getCode());
                assertNull(error.getDescription());
                assertEquals(400, error.getHTTPStatusCode());
        }
}
