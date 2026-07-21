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


import com.nimbusds.oauth2.sdk.Scope;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.*;


class BearerTokenErrorTest {


        @Test
        void constantCodes() {

                assertNull(BearerTokenError.MISSING_TOKEN.getCode());
                assertEquals("invalid_request", BearerTokenError.INVALID_REQUEST.getCode());
                assertEquals("invalid_token", BearerTokenError.INVALID_TOKEN.getCode());
                assertEquals("insufficient_scope", BearerTokenError.INSUFFICIENT_SCOPE.getCode());
        }


        @Test
        void minimalConstructor()
                throws Exception {

                String code = "invalid_request";
                String description = "Invalid request";
                BearerTokenError error = new BearerTokenError(code, description);
                assertEquals(AccessTokenType.BEARER, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());

                String wwwHeader = error.toWWWAuthenticateHeader();
                assertEquals("Bearer error=\"invalid_request\", error_description=\"Invalid request\"", wwwHeader);

                error = BearerTokenError.parse(wwwHeader);

                assertEquals(AccessTokenType.BEARER, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());
        }


        @Test
        void partConstructor()
                throws Exception {

                String code = "invalid_request";
                String description = "Invalid request";
                int statusCode = 400;
                BearerTokenError error = new BearerTokenError(code, description, statusCode);
                assertEquals(AccessTokenType.BEARER, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(400, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());

                String wwwHeader = error.toWWWAuthenticateHeader();
                assertEquals("Bearer error=\"invalid_request\", error_description=\"Invalid request\"", wwwHeader);

                error = BearerTokenError.parse(wwwHeader);
                assertEquals(AccessTokenType.BEARER, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());
        }


        @Test
        void fullConstructor()
                throws Exception {

                String code = "invalid_request";
                String description = "Invalid request";
                int statusCode = 400;
                URI uri = URI.create("https://c2id.com/errors/invalid_request");
                String realm = "c2id.com";
                Scope scope = new Scope("read", "write");
                BearerTokenError error = new BearerTokenError(code, description, statusCode, uri, realm, scope);
                assertEquals(AccessTokenType.BEARER, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertEquals(uri, error.getURI());
                assertEquals(400, error.getHTTPStatusCode());
                assertEquals(realm, error.getRealm());
                assertEquals(scope, error.getScope());

                String wwwHeader = error.toWWWAuthenticateHeader();
                assertEquals("Bearer realm=\"c2id.com\", error=\"invalid_request\", error_description=\"Invalid request\", error_uri=\"https://c2id.com/errors/invalid_request\", scope=\"read write\"", wwwHeader);

                error = BearerTokenError.parse(wwwHeader);

                assertEquals(AccessTokenType.BEARER, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertEquals(uri, error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertEquals(realm, error.getRealm());
                assertEquals(scope, error.getScope());
        }


        @Test
        void serializeAndParseWWWAuthHeader()
                throws Exception {

                BearerTokenError error = BearerTokenError.INVALID_TOKEN.setRealm("example.com");

                assertEquals("example.com", error.getRealm());
                assertEquals("invalid_token", error.getCode());

                String wwwAuth = error.toWWWAuthenticateHeader();

                error = BearerTokenError.parse(wwwAuth);

                assertEquals("example.com", error.getRealm());
                assertEquals("invalid_token", error.getCode());
        }


        @Test
        void nullRealm() {

                BearerTokenError error = BearerTokenError.INVALID_REQUEST.setRealm(null);

                assertNull(error.getRealm());
        }


        @Test
        void noErrorCode()
                throws Exception {

                String wwwAuth = "Bearer realm=\"example.com\"";

                BearerTokenError error = BearerTokenError.parse(wwwAuth);

                assertEquals(BearerTokenError.MISSING_TOKEN, error);

                assertEquals("example.com", error.getRealm());
                assertNull(error.getCode());
        }


        @Test
        void emptyRealm()
                throws Exception {

                String wwwAuth = "Bearer realm=\"\"";

                BearerTokenError error = BearerTokenError.parse(wwwAuth);

                assertEquals(BearerTokenError.MISSING_TOKEN, error);

                assertEquals("", error.getRealm());
                assertNull(error.getCode());
        }


        @Test
        void blankRealm()
                throws Exception {

                String wwwAuth = "Bearer realm=\" \"";

                BearerTokenError error = BearerTokenError.parse(wwwAuth);

                assertEquals(BearerTokenError.MISSING_TOKEN, error);

                assertEquals(" ", error.getRealm());
                assertNull(error.getCode());
        }


        @Test
        void realmAtCharLimit256()
                throws Exception {

                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 256; i++) {
                        sb.append('x');
                }

                String wwwAuth = "Bearer realm=\"" + sb + "\"";

                BearerTokenError error = BearerTokenError.parse(wwwAuth);

                assertEquals(BearerTokenError.MISSING_TOKEN, error);

                assertEquals(sb.toString(), error.getRealm());
                assertNull(error.getCode());
        }


        @Test
        void realmBeyondCharLimit256()
                throws Exception {

                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 256 + 1; i++) {
                        sb.append('x');
                }

                String wwwAuth = "Bearer realm=\"" + sb + "\"";

                BearerTokenError error = BearerTokenError.parse(wwwAuth);

                assertEquals(BearerTokenError.MISSING_TOKEN, error);
                assertNull(error.getRealm(), "Too long, not parsed");
                assertNull(error.getCode());
        }


        @Test
        void insufficientScope()
                throws Exception {

                BearerTokenError error = BearerTokenError.INSUFFICIENT_SCOPE;
                error = error.setScope(Scope.parse("offline_access"));

                String wwwAuth = error.toWWWAuthenticateHeader();

                error = BearerTokenError.parse(wwwAuth);

                assertEquals(Scope.parse("offline_access"), error.getScope());
        }


        @Test
        void setDescription() {

                assertEquals("description", BearerTokenError.INSUFFICIENT_SCOPE.setDescription("description").getDescription());
        }


        @Test
        void appendDescription() {

                assertEquals("Insufficient scope: offline_access", BearerTokenError.INSUFFICIENT_SCOPE.appendDescription(": offline_access").getDescription());
        }


        @Test
        void setHTTPStatusCode() {

                assertEquals(400, BearerTokenError.INSUFFICIENT_SCOPE.setHTTPStatusCode(400).getHTTPStatusCode());
        }


        @Test
        void setURI()
                throws Exception {

                URI uri = new URI("http://example.com");

                assertEquals(uri, BearerTokenError.INSUFFICIENT_SCOPE.setURI(uri).getURI());
        }


        @Test
        void parseInvalidTokenHeader()
                throws Exception {

                String header = "Bearer error=\"invalid_token\", error_description=\"Invalid access token\"";

                BearerTokenError error = BearerTokenError.parse(header);

                assertEquals(BearerTokenError.INVALID_TOKEN, error);
                assertEquals("Invalid access token", error.getDescription());
                assertNull(error.getURI());
                assertNull(error.getRealm());
        }


        // see https://bitbucket.org/connect2id/oauth-2.0-sdk-with-openid-connect-extensions/issues/197/userinfo-error-response-by-google-not
        @Test
        void parseGoogleBearerTokenError()
                throws Exception {

                String header = "Bearer realm=\"https://acounts.google.com/\", error=invalid_token";

                BearerTokenError error = BearerTokenError.parse(header);
                assertEquals(BearerTokenError.INVALID_TOKEN, error);
                assertEquals("invalid_token", error.getCode());
                assertNull(error.getDescription());
                assertNull(error.getURI());
                assertEquals("https://acounts.google.com/", error.getRealm());
        }


        // see https://bitbucket.org/connect2id/oauth-2.0-sdk-with-openid-connect-extensions/issues/197/userinfo-error-response-by-google-not
        @Test
        void parseGoogleBearerTokenErrorExtended()
                throws Exception {

                String header = "Bearer realm=\"https://acounts.google.com/\", error=invalid_token, error_description=\"Invalid access token\"";

                BearerTokenError error = BearerTokenError.parse(header);
                assertEquals(BearerTokenError.INVALID_TOKEN, error);
                assertEquals("invalid_token", error.getCode());
                assertEquals("Invalid access token", error.getDescription());
                assertNull(error.getURI());
                assertEquals("https://acounts.google.com/", error.getRealm());
        }


        @Test
        void realmWithEscapeDoubleQuotes()
                throws Exception {

                BearerTokenError error = BearerTokenError.INVALID_TOKEN.setRealm("\"my-realm\"");

                assertEquals("\"my-realm\"", error.getRealm());

                String wwwAuthHeader = error.toWWWAuthenticateHeader();

                assertEquals("Bearer realm=\"\\\"my-realm\\\"\", error=\"invalid_token\", error_description=\"Invalid access token\"", wwwAuthHeader);

                BearerTokenError parsed = BearerTokenError.parse(wwwAuthHeader);

                assertEquals(error.getRealm(), parsed.getRealm());
        }


        @Test
        void invalidCharsInErrorCode() {

                try {
                        new BearerTokenError("\"invalid_token\"", null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("Illegal char(s) in code, see RFC 6749, section 5.2", e.getMessage());
                }
        }


        @Test
        void invalidCharsInErrorDescription() {

                try {
                        new BearerTokenError("invalid_token", "Invalid token: \"abc\"");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("Illegal char(s) in description, see RFC 6749, section 5.2", e.getMessage());
                }
        }


        @Test
        void invalidCharsInScope() {

                try {
                        BearerTokenError.INSUFFICIENT_SCOPE.setScope(new Scope("read", "\"write\""));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The scope contains illegal characters, see RFC 6750, section 3", e.getMessage());
                }
        }


        @Test
        void parseWWWAuthenticateHeaderInvalidCharsInErrorCode()
                throws Exception {

                // skip invalid error code
                assertNull(BearerTokenError.parse("Bearer error=\"\"invalid token\"").getCode());
        }


        @Test
        void ignoreParseInvalidErrorURI()
                throws Exception {

                BearerTokenError error = BearerTokenError.parse("Bearer error=invalid_token, error_uri=\"a b c\"");

                assertEquals(BearerTokenError.INVALID_TOKEN.getCode(), error.getCode());
                assertNull(error.getURI());
        }


        // Test lenient parsing with comma after Bearer
        //  https://tools.ietf.org/html/rfc6750#section-3.1
        @Test
        void parseWithCommaAfterBearer()
                throws Exception {

                BearerTokenError error = BearerTokenError.parse("Bearer, error=\"invalid_token\", error_description=\"The Token was expired\"");
                assertEquals("invalid_token", error.getCode());
                assertEquals("The Token was expired", error.getDescription());
                assertNull(error.getRealm());
                assertNull(error.getScope());
                assertEquals(0, error.getHTTPStatusCode(), "HTTP status code not known"); // Not known
        }
}
