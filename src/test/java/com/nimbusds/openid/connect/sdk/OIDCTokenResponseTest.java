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

package com.nimbusds.openid.connect.sdk;


import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import com.nimbusds.openid.connect.sdk.token.OIDCTokens;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the OpenID Connect token response.
 */
public class OIDCTokenResponseTest {


        // Example ID token from OIDC Standard
        private static final String ID_TOKEN_STRING = "eyJhbGciOiJSUzI1NiJ9.ew0KICAgICJpc3MiOiAiaHR0cDovL" +
                "3NlcnZlci5leGFtcGxlLmNvbSIsDQogICAgInVzZXJfaWQiOiAiMjQ4Mjg5NzYxM" +
                "DAxIiwNCiAgICAiYXVkIjogInM2QmhkUmtxdDMiLA0KICAgICJub25jZSI6ICJuL" +
                "TBTNl9XekEyTWoiLA0KICAgICJleHAiOiAxMzExMjgxOTcwLA0KICAgICJpYXQiO" +
                "iAxMzExMjgwOTcwDQp9.lsQI_KNHpl58YY24G9tUHXr3Yp7OKYnEaVpRL0KI4szT" +
                "D6GXpZcgxIpkOCcajyDiIv62R9rBWASV191Akk1BM36gUMm8H5s8xyxNdRfBViCa" +
                "xTqHA7X_vV3U-tSWl6McR5qaSJaNQBpg1oGPjZdPG7zWCG-yEJC4-Fbx2FPOS7-h" +
                "5V0k33O5Okd-OoDUKoFPMd6ur5cIwsNyBazcsHdFHqWlCby5nl_HZdW-PHq0gjzy" +
                "JydB5eYIvOfOHYBRVML9fKwdOLM2xVxJsPwvy3BqlVKc593p2WwItIg52ILWrc6A" +
                "tqkqHxKsAXLVyAoVInYkl_NDBkCqYe2KgNJFzfEC8g";


        public static JWT ID_TOKEN;


        static {
                try {
                        ID_TOKEN = JWTParser.parse(ID_TOKEN_STRING);
                } catch (Exception e) {
                        ID_TOKEN = null;
                }
        }


        @Test
        void withIDTokenJWT()
                throws Exception {

                OIDCTokens tokens = new OIDCTokens(ID_TOKEN, new BearerAccessToken("abc123"), new RefreshToken("def456"));

                OIDCTokenResponse response = new OIDCTokenResponse(tokens);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertTrue(response.getCustomParameters().isEmpty());

                HTTPResponse httpResponse = response.toHTTPResponse();

                response = OIDCTokenResponse.parse(httpResponse);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertTrue(response.getCustomParameters().isEmpty());
        }


        @Test
        void withIDTokenJWTAndCustomParams()
                throws Exception {

                OIDCTokens tokens = new OIDCTokens(ID_TOKEN, new BearerAccessToken("abc123"), new RefreshToken("def456"));
                Map<String, Object> customParams = new HashMap<>();
                customParams.put("sub_sid", "abc");
                customParams.put("priority", 10);

                OIDCTokenResponse response = new OIDCTokenResponse(tokens, customParams);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertEquals("abc", response.getCustomParameters().get("sub_sid"));
                assertEquals(10, ((Number)response.getCustomParameters().get("priority")).intValue());
                assertEquals(2, response.getCustomParameters().size());

                HTTPResponse httpResponse = response.toHTTPResponse();

                response = OIDCTokenResponse.parse(httpResponse);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertEquals("abc", response.getCustomParameters().get("sub_sid"));
                assertEquals(10, ((Number)response.getCustomParameters().get("priority")).intValue());
                assertEquals(2, response.getCustomParameters().size());
        }


        @Test
        void withIDTokenString()
                throws Exception {

                OIDCTokens tokens = new OIDCTokens(ID_TOKEN_STRING, new BearerAccessToken("abc123"), new RefreshToken("def456"));

                OIDCTokenResponse response = new OIDCTokenResponse(tokens);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertTrue(response.getCustomParameters().isEmpty());

                HTTPResponse httpResponse = response.toHTTPResponse();

                response = OIDCTokenResponse.parse(httpResponse);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertTrue(response.getCustomParameters().isEmpty());
        }


        @Test
        void withIDTokenStringAndCustomParams()
                throws Exception {

                OIDCTokens tokens = new OIDCTokens(ID_TOKEN_STRING, new BearerAccessToken("abc123"), new RefreshToken("def456"));
                Map<String, Object> customParams = new HashMap<>();
                customParams.put("sub_sid", "abc");
                customParams.put("priority", 10);

                OIDCTokenResponse response = new OIDCTokenResponse(tokens, customParams);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertEquals("abc", response.getCustomParameters().get("sub_sid"));
                assertEquals(10, ((Number)response.getCustomParameters().get("priority")).intValue());
                assertEquals(2, response.getCustomParameters().size());

                HTTPResponse httpResponse = response.toHTTPResponse();

                response = OIDCTokenResponse.parse(httpResponse);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDTokenString());
                assertEquals(ID_TOKEN_STRING, response.getOIDCTokens().getIDToken().serialize());
                assertEquals("abc", response.getCustomParameters().get("sub_sid"));
                assertEquals(10, ((Number)response.getCustomParameters().get("priority")).intValue());
                assertEquals(2, response.getCustomParameters().size());
        }


        @Test
        void withInvalidIDTokenString()
                throws Exception {

                String invalidIDTokenString = "ey...";
                OIDCTokens tokens = new OIDCTokens(invalidIDTokenString, new BearerAccessToken("abc123"), new RefreshToken("def456"));
                OIDCTokenResponse response = new OIDCTokenResponse(tokens);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertNull(response.getOIDCTokens().getIDToken());
                assertEquals(invalidIDTokenString, response.getOIDCTokens().getIDTokenString());

                JSONObject jsonObject = response.toJSONObject();

                try {
                        OIDCTokenResponse.parse(jsonObject);
                        fail();

                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void withoutIDToken()
                throws Exception {

                OIDCTokens tokens = new OIDCTokens(new BearerAccessToken("abc123"), new RefreshToken("def456"));
                OIDCTokenResponse response = new OIDCTokenResponse(tokens);

                assertTrue(response.indicatesSuccess());
                assertEquals("abc123", response.getOIDCTokens().getAccessToken().getValue());
                assertEquals("def456", response.getOIDCTokens().getRefreshToken().getValue());
                assertNull(response.getOIDCTokens().getIDToken());
                assertNull(response.getOIDCTokens().getIDTokenString());

                JSONObject jsonObject = response.toJSONObject();
                assertEquals(tokens.getAccessToken().getValue(), jsonObject.get("access_token"));
                assertEquals("Bearer", jsonObject.get("token_type"));
                assertEquals(3, jsonObject.size());


                OIDCTokenResponse parsedResponse = OIDCTokenResponse.parse(jsonObject);
                assertEquals(tokens.getAccessToken().getValue(), parsedResponse.getOIDCTokens().getAccessToken().getValue());
                assertEquals(tokens.getRefreshToken().getValue(), parsedResponse.getOIDCTokens().getRefreshToken().getValue());
                assertNull(parsedResponse.getOIDCTokens().getIDToken());
                assertNull(parsedResponse.getOIDCTokens().getIDTokenString());
        }
}
