/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2021, Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk.token;


import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.ParseException;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;


class AccessTokenParseUtilsTest {


        @Test
        void determineAccessTokenTypeBearer()
                throws Exception {

                for (String header: Arrays.asList(
                        "Bearer na3uJaeJaipheexohf8zi0ong9ayienu",
                        "bearer na3uJaeJaipheexohf8zi0ong9ayienu",
                        "BEARER na3uJaeJaipheexohf8zi0ong9ayienu")) {
                        assertEquals(AccessTokenType.BEARER, AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader(header));
                }
        }


        @Test
        void determineAccessTokenTypeDPoP()
                throws Exception {

                for (String header: Arrays.asList(
                        "DPoP na3uJaeJaipheexohf8zi0ong9ayienu",
                        "dpop na3uJaeJaipheexohf8zi0ong9ayienu",
                        "DPOP na3uJaeJaipheexohf8zi0ong9ayienu")) {
                        assertEquals(AccessTokenType.DPOP, AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader(header));
                }
        }


        @Test
        void determineAccessTokenTypeNull()
                throws Exception {

                try {
                        AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader(null);
                        fail();
                } catch (NullPointerException e) {
                        // ok
                }
        }


        @Test
        void determineAccessTokenTypeEmpty() {
                try {
                        AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid Authorization header", e.getMessage());
                }
        }


        @Test
        void determineAccessTokenTypeBlank() {
                try {
                        AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader(" ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid Authorization header", e.getMessage());
                }
        }


        @Test
        void determineAccessTokenTypeSchemeOnly() {
                try {
                        AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader("Bearer");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid Authorization header", e.getMessage());
                }
        }


        @Test
        void determineAccessTokenTypeBearerFollowedByWhitespace() {
                try {
                        AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader("Bearer ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid Authorization header", e.getMessage());
                }
        }


        @Test
        void determineAccessTokenTypeSID()
                throws Exception {

                AccessTokenType type = AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader("SID na3uJaeJaipheexohf8zi0ong9ayienu");
                assertEquals("SID", type.getValue());
        }


        @Test
        void determineAccessTokenTypeSIDFollowedByWhitespace() {
                try {
                        AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader("SID ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid Authorization header", e.getMessage());
                }
        }


        @Test
        void determineAccessTokenTypeUnknownScheme()
                throws Exception {

                AccessTokenType type = AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader("CustomAuth token123");
                assertEquals("CustomAuth", type.getValue());
        }


        @Test
        void determineAccessTokenTypeMultipleSpaces()
                throws Exception {

                AccessTokenType type = AccessTokenParseUtils.determineAccessTokenTypeFromAuthorizationHeader("Bearer    token123");
                assertEquals(AccessTokenType.BEARER, type);
        }


        @Test
        void parseValueFromHeaderBearer()
                throws Exception {

                String tokenValue = "ooth3oo1Ahth9toh";

                for (String header: Arrays.asList(
                        "Bearer ooth3oo1Ahth9toh",
                        "bearer ooth3oo1Ahth9toh",
                        "BEARER ooth3oo1Ahth9toh")) {
                        assertEquals(tokenValue, AccessTokenParseUtils.parseValueFromAuthorizationHeader(header, AccessTokenType.BEARER));
                }
        }


        @Test
        void parseValueFromHeaderDPoP()
                throws Exception {

                String tokenValue = "ooth3oo1Ahth9toh";

                for (String header: Arrays.asList(
                        "DPoP ooth3oo1Ahth9toh",
                        "dpop ooth3oo1Ahth9toh",
                        "DPOP ooth3oo1Ahth9toh")) {
                        assertEquals(tokenValue, AccessTokenParseUtils.parseValueFromAuthorizationHeader(header, AccessTokenType.DPOP));
                }
        }


        @Test
        void parseValueFromHeaderSID()
                throws Exception {

                String tokenValue = "WYqFXK7Q4HFnJv0hiT3Fgw.-oVkvSXgalUuMQDfEsh1lw";

                for (String header: Arrays.asList(
                        "SID " + tokenValue,
                        "Sid " + tokenValue,
                        "SID " + tokenValue)) {
                        assertEquals(tokenValue, AccessTokenParseUtils.parseValueFromAuthorizationHeader(header, new AccessTokenType("SID")));
                }
        }


        @Test
        void parseValueFromHeaderEmptyHeader() {

                for (AccessTokenType type: Arrays.asList(AccessTokenType.BEARER, AccessTokenType.DPOP, new AccessTokenType("SID"))) {
                        try {
                                AccessTokenParseUtils.parseValueFromAuthorizationHeader(" ", type);
                                fail();
                        } catch (ParseException e) {
                                assertEquals("Missing HTTP Authorization header", e.getMessage());
                                ErrorObject errorObject = e.getErrorObject();
                                assertNotNull(errorObject);
                                assertNull(errorObject.getCode(), type + "");
                                assertNull(errorObject.getDescription(), type + "");
                                assertEquals(401, errorObject.getHTTPStatusCode());
                        }
                }
        }


        @Test
        void parseValueFromHeaderInvalidHeader() {

                for (AccessTokenType type: Arrays.asList(AccessTokenType.BEARER, AccessTokenType.DPOP, new AccessTokenType("SID"))) {
                        try {
                                AccessTokenParseUtils.parseValueFromAuthorizationHeader("xxxx", type);
                                fail();
                        } catch (ParseException e) {
                                assertEquals("Invalid HTTP Authorization header value", e.getMessage());
                                ErrorObject errorObject = e.getErrorObject();
                                assertNotNull(errorObject);
                                assertEquals("invalid_request", errorObject.getCode());
                                assertEquals("Invalid request", errorObject.getDescription());
                                assertEquals(400, errorObject.getHTTPStatusCode());
                        }
                }
        }


        @Test
        void parseValueFromHeaderMissingToken() {

                for (AccessTokenType type: Arrays.asList(AccessTokenType.BEARER, AccessTokenType.DPOP, new AccessTokenType("SID"))) {
                        try {
                                AccessTokenParseUtils.parseValueFromAuthorizationHeader(type + " ", type);
                                fail();
                        } catch (ParseException e) {
                                assertEquals("Invalid HTTP Authorization header value: Missing token", e.getMessage());
                                ErrorObject errorObject = e.getErrorObject();
                                assertNotNull(errorObject);
                                assertEquals("invalid_request", errorObject.getCode());
                                assertEquals("Invalid request", errorObject.getDescription());
                                assertEquals(400, errorObject.getHTTPStatusCode());
                        }
                }
        }


        @Test
        void parseValueFromHeaderTokenTypeMismatch() {

                try {
                        AccessTokenParseUtils.parseValueFromAuthorizationHeader("DPoP ooSh1eiMowae6ahK", AccessTokenType.BEARER);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Token type must be Bearer", e.getMessage());
                        ErrorObject errorObject = e.getErrorObject();
                        assertNotNull(errorObject);
                        assertEquals("invalid_request", errorObject.getCode());
                        assertEquals("Invalid request", errorObject.getDescription());
                        assertEquals(400, errorObject.getHTTPStatusCode());
                }

                try {
                        AccessTokenParseUtils.parseValueFromAuthorizationHeader("Bearer ooSh1eiMowae6ahK", AccessTokenType.DPOP);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Token type must be DPoP", e.getMessage());
                        ErrorObject errorObject = e.getErrorObject();
                        assertNotNull(errorObject);
                        assertEquals("invalid_request", errorObject.getCode());
                        assertEquals("Invalid request", errorObject.getDescription());
                        assertEquals(400, errorObject.getHTTPStatusCode());
                }

                try {
                        AccessTokenParseUtils.parseValueFromAuthorizationHeader("Bearer ooSh1eiMowae6ahK", new AccessTokenType("SID"));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Token type must be SID", e.getMessage());
                        ErrorObject errorObject = e.getErrorObject();
                        assertNotNull(errorObject);
                        assertEquals("invalid_request", errorObject.getCode());
                        assertEquals("Invalid request", errorObject.getDescription());
                        assertEquals(400, errorObject.getHTTPStatusCode());
                }
        }


        @Test
        void parseValueFromHeaderNullHeader() {
                try {
                        AccessTokenParseUtils.parseValueFromAuthorizationHeader(null, AccessTokenType.BEARER);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing HTTP Authorization header", e.getMessage());
                }
        }


        @Test
        void parseValueFromHeaderNullTokenType()
                throws Exception {

                try {
                        AccessTokenParseUtils.parseValueFromAuthorizationHeader("Bearer token123", null);
                        fail();
                } catch (NullPointerException e) {
                        // Expected
                }
        }


        @Test
        void parseValueFromHeaderTokenWithWhitespace()
                throws Exception {

                String tokenValue = AccessTokenParseUtils.parseValueFromAuthorizationHeader("Bearer    token123", AccessTokenType.BEARER);
                assertEquals("token123", tokenValue);
        }


        @Test
        void parseExpiresIn()
                throws Exception {

                for (Object value: Arrays.asList(600L, 600, "600")) {
                        JSONObject jsonObject = new JSONObject();
                        jsonObject.put("expires_in", value);

                        assertEquals(600L, AccessTokenParseUtils.parseLifetimeFromJSONObject(jsonObject));
                }
        }


        @Test
        void parseExpiresInNotInteger() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("expires_in", "abc");

                try {
                        AccessTokenParseUtils.parseLifetimeFromJSONObject(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid expires_in", e.getMessage());
                }
        }


        @Test
        void parseExpiresInMissing()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                assertEquals(0L, AccessTokenParseUtils.parseLifetimeFromJSONObject(jsonObject));
        }


        @Test
        void parseExpiresInNullJSONObject()
                throws Exception {

                try {
                        AccessTokenParseUtils.parseLifetimeFromJSONObject(null);
                        fail();
                } catch (NullPointerException e) {
                        // Expected
                }
        }


        @Test
        void parseExpiresInNegativeValue() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("expires_in", -100);
                try {
                        AccessTokenParseUtils.parseLifetimeFromJSONObject(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid expires_in", e.getMessage());
                }
        }


        @Test
        void parseExpiresInZeroValue()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("expires_in", 0);
                assertEquals(0L, AccessTokenParseUtils.parseLifetimeFromJSONObject(jsonObject));
        }
}
