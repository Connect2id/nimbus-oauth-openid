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

package com.nimbusds.oauth2.sdk.token;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.rar.AuthorizationDetail;
import com.nimbusds.oauth2.sdk.rar.AuthorizationType;
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URL;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class DPoPAccessTokenTest {


        @Test
        void valueConstructor()
                throws Exception {

                AccessToken token = new DPoPAccessToken("abc");
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(0L, token.getLifetime());
                assertNull(token.getScope());

                assertEquals("DPoP abc", token.toAuthorizationHeader());

                JSONObject jsonObject = token.toJSONObject();

                assertEquals("abc", jsonObject.get("access_token"));
                assertEquals("DPoP", jsonObject.get("token_type"));
                assertEquals(2, jsonObject.size());

                token = DPoPAccessToken.parse(jsonObject);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(0L, token.getLifetime());
                assertNull(token.getScope());

                assertTrue(token.getParameterNames().contains("access_token"));
                assertTrue(token.getParameterNames().contains("token_type"));
                assertEquals(2, token.getParameterNames().size());
        }


        @Test
        void valueConstructorLifetimeScope()
                throws Exception {

                Scope scope = new Scope("read", "write");

                AccessToken token = new DPoPAccessToken("abc", 1500L, scope);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(1500L, token.getLifetime());
                assertEquals(scope, token.getScope());
                assertNull(token.getIssuedTokenType());

                assertEquals("DPoP abc", token.toAuthorizationHeader());

                JSONObject jsonObject = token.toJSONObject();

                assertEquals("abc", jsonObject.get("access_token"));
                assertEquals("DPoP", jsonObject.get("token_type"));
                assertEquals(1500L, jsonObject.get("expires_in"));
                assertEquals(scope.toString(), jsonObject.get("scope"));
                assertEquals(4, jsonObject.size());

                token = DPoPAccessToken.parse(jsonObject);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(1500L, token.getLifetime());
                assertEquals(scope, token.getScope());
                assertNull(token.getIssuedTokenType());

                assertTrue(token.getParameterNames().contains("access_token"));
                assertTrue(token.getParameterNames().contains("token_type"));
                assertTrue(token.getParameterNames().contains("expires_in"));
                assertTrue(token.getParameterNames().contains("scope"));
                assertEquals(4, token.getParameterNames().size());
        }


        @Test
        void valueConstructorLifetimeScopeUri()
                throws Exception {

                Scope scope = new Scope("read", "write");

                AccessToken token = new DPoPAccessToken("abc", 1500L, scope, TokenTypeURI.ACCESS_TOKEN);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(1500L, token.getLifetime());
                assertEquals(scope, token.getScope());
                assertEquals(TokenTypeURI.ACCESS_TOKEN, token.getIssuedTokenType());

                assertEquals("DPoP abc", token.toAuthorizationHeader());

                JSONObject jsonObject = token.toJSONObject();

                assertEquals("abc", jsonObject.get("access_token"));
                assertEquals("DPoP", jsonObject.get("token_type"));
                assertEquals(1500L, jsonObject.get("expires_in"));
                assertEquals(scope.toString(), jsonObject.get("scope"));
                assertEquals(TokenTypeURI.ACCESS_TOKEN, TokenTypeURI.parse((String)jsonObject.get("issued_token_type")));
                assertEquals(5, jsonObject.size());

                token = DPoPAccessToken.parse(jsonObject);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(1500L, token.getLifetime());
                assertEquals(scope, token.getScope());
                assertEquals(TokenTypeURI.ACCESS_TOKEN, token.getIssuedTokenType());

                assertTrue(token.getParameterNames().contains("access_token"));
                assertTrue(token.getParameterNames().contains("token_type"));
                assertTrue(token.getParameterNames().contains("expires_in"));
                assertTrue(token.getParameterNames().contains("scope"));
                assertTrue(token.getParameterNames().contains("issued_token_type"));
                assertEquals(5, token.getParameterNames().size());
        }


        @Test
        void valueConstructorLifetimeScopeRarUri()
                throws Exception {

                Scope scope = new Scope("read", "write");

                List<AuthorizationDetail> authorizationDetails = Collections.singletonList(new AuthorizationDetail.Builder(new AuthorizationType("example_api")).build());

                AccessToken token = new DPoPAccessToken("abc", 1500L, scope, authorizationDetails, TokenTypeURI.ACCESS_TOKEN);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(1500L, token.getLifetime());
                assertEquals(scope, token.getScope());
                assertEquals(authorizationDetails, token.getAuthorizationDetails());
                assertEquals(TokenTypeURI.ACCESS_TOKEN, token.getIssuedTokenType());

                assertEquals("DPoP abc", token.toAuthorizationHeader());

                JSONObject jsonObject = token.toJSONObject();

                assertEquals("abc", jsonObject.get("access_token"));
                assertEquals("DPoP", jsonObject.get("token_type"));
                assertEquals(1500L, jsonObject.get("expires_in"));
                assertEquals(scope.toString(), jsonObject.get("scope"));
                assertEquals(AuthorizationDetail.toJSONArray(authorizationDetails), JSONObjectUtils.getJSONArray(jsonObject, "authorization_details"));
                assertEquals(TokenTypeURI.ACCESS_TOKEN, TokenTypeURI.parse((String)jsonObject.get("issued_token_type")));
                assertEquals(6, jsonObject.size());

                token = DPoPAccessToken.parse(jsonObject);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(1500L, token.getLifetime());
                assertEquals(scope, token.getScope());
                assertEquals(authorizationDetails, token.getAuthorizationDetails());
                assertEquals(TokenTypeURI.ACCESS_TOKEN, token.getIssuedTokenType());

                assertTrue(token.getParameterNames().contains("access_token"));
                assertTrue(token.getParameterNames().contains("token_type"));
                assertTrue(token.getParameterNames().contains("expires_in"));
                assertTrue(token.getParameterNames().contains("scope"));
                assertTrue(token.getParameterNames().contains("authorization_details"));
                assertTrue(token.getParameterNames().contains("issued_token_type"));
                assertEquals(6, token.getParameterNames().size());
        }


        @Test
        void parseFromHeader()
                throws Exception {

                AccessToken token = AccessToken.parse("DPoP abc", AccessTokenType.DPOP);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(0L, token.getLifetime());
                assertNull(token.getScope());

                assertTrue(token.getParameterNames().contains("access_token"));
                assertTrue(token.getParameterNames().contains("token_type"));
                assertEquals(2, token.getParameterNames().size());
        }


        @Test
        void parseFromHeaderCaseInsensitive()
                throws Exception {

                AccessToken token = DPoPAccessToken.parse("DPOP abc", AccessTokenType.DPOP);
                assertEquals(AccessTokenType.DPOP, token.getType());
                assertEquals("abc", token.getValue());
                assertEquals(0L, token.getLifetime());
                assertNull(token.getScope());

                assertTrue(token.getParameterNames().contains("access_token"));
                assertTrue(token.getParameterNames().contains("token_type"));
                assertEquals(2, token.getParameterNames().size());
        }


        @Test
        void parseFromHeaderMissing() {

                try {
                        AccessToken.parse(null, AccessTokenType.DPOP);
                        fail();
                } catch (ParseException e) {
                        assertEquals(DPoPTokenError.MISSING_TOKEN.getHTTPStatusCode(), e.getErrorObject().getHTTPStatusCode());
                        assertEquals(DPoPTokenError.MISSING_TOKEN.getCode(), e.getErrorObject().getCode());
                }
        }


        @Test
        void parseFromHeaderMissingName() {

                try {
                        AccessToken.parse("abc", AccessTokenType.DPOP);
                        fail();
                } catch (ParseException e) {
                        System.err.println(e.getMessage());
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getHTTPStatusCode(), e.getErrorObject().getHTTPStatusCode());
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                }
        }


        @Test
        void parseFromHeaderMissingValue() {

                try {
                        AccessToken.parse("DPoP ", AccessTokenType.DPOP);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid HTTP Authorization header value: Missing token", e.getMessage());
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getHTTPStatusCode(), e.getErrorObject().getHTTPStatusCode());
                }
        }


        @Test
        void parseFromQueryParameters()
                throws Exception {

                Map<String, List<String>> params = new HashMap<>();
                params.put("access_token", Collections.singletonList("abc"));

                assertEquals("abc", DPoPAccessToken.parse(params).getValue());
        }


        @Test
        void parseFromQueryParametersMissing() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("some_param", Collections.singletonList("abc"));

                try {
                        DPoPAccessToken.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing access token parameter", e.getMessage());
                        assertEquals(DPoPTokenError.MISSING_TOKEN.getHTTPStatusCode(), e.getErrorObject().getHTTPStatusCode());
                        assertEquals(DPoPTokenError.MISSING_TOKEN.getCode(), e.getErrorObject().getCode());
                }
        }


        @Test
        void parseFromQueryParametersEmpty() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("access_token", Collections.singletonList(""));

                try {
                        DPoPAccessToken.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Blank / empty access token", e.getMessage());
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getHTTPStatusCode(), e.getErrorObject().getHTTPStatusCode());
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                }
        }


        @Test
        void parseFromHTTPRequest()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/reg/123"));
                httpRequest.setAuthorization("DPoP abc");

                DPoPAccessToken accessToken = DPoPAccessToken.parse(httpRequest);

                assertEquals("abc", accessToken.getValue());
        }


        @Test
        void parseFromHTTPRequestMissing()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/reg/123"));

                try {
                        DPoPAccessToken.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals(401, e.getErrorObject().getHTTPStatusCode());
                        assertNull(e.getErrorObject().getCode());
                }
        }


        @Test
        void parseFromHTTPRequestInvalid()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/reg/123"));
                httpRequest.setAuthorization("DPoP");

                try {
                        DPoPAccessToken.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getHTTPStatusCode(), e.getErrorObject().getHTTPStatusCode());
                        assertEquals(DPoPTokenError.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                }
        }


        @Test
        void parseFromJSONObjectInvalidAuthorizationDetails()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("access_token", "abc");
                jsonObject.put("token_type", "DPoP");
                jsonObject.put("authorization_details", JSONArrayUtils.parse("[{},{}]"));

                try {
                        DPoPAccessToken.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid authorization detail at position 0: Illegal or missing type", e.getMessage());
                }
        }


        @Test
        void parseFromJSONObjectInvalidIssuedTokenType() {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("access_token", "abc");
                jsonObject.put("token_type", "DPoP");
                jsonObject.put("issued_token_type", "invalid uri");

                try {
                        DPoPAccessToken.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid issued_token_type", e.getMessage());
                }
        }


        @Test
        void customParameters() {

                DPoPAccessToken token = new DPoPAccessToken("abc");

                assertTrue(token.getCustomParameters().isEmpty());

                token.getCustomParameters().put("access_token_x", "xyz");

                assertEquals("xyz", token.getCustomParameters().get("access_token_x"));
                assertEquals(1, token.getCustomParameters().size());

                assertTrue(token.getParameterNames().contains("token_type"));
                assertTrue(token.getParameterNames().contains("access_token"));
                assertTrue(token.getParameterNames().contains("access_token_x"));
                assertEquals(3, token.getParameterNames().size());

                JSONObject jsonObject = token.toJSONObject();
                assertEquals(token.getType().getValue(), jsonObject.get("token_type"));
                assertEquals(token.getValue(), jsonObject.get("access_token"));
                assertEquals("xyz", jsonObject.get("access_token_x"));
                assertEquals(3, jsonObject.size());
        }
}
