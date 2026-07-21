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


import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.oauth2.sdk.Scope;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;


class DPoPTokenErrorTest {


        @Test
        void constants() {

                assertNull(DPoPTokenError.MISSING_TOKEN.getCode());
                assertNull(DPoPTokenError.MISSING_TOKEN.getDescription());
                assertEquals(401, DPoPTokenError.MISSING_TOKEN.getHTTPStatusCode());
                assertNull(DPoPTokenError.MISSING_TOKEN.getJWSAlgorithms());

                assertEquals("invalid_request", DPoPTokenError.INVALID_REQUEST.getCode());
                assertEquals("Invalid request", DPoPTokenError.INVALID_REQUEST.getDescription());
                assertEquals(400, DPoPTokenError.INVALID_REQUEST.getHTTPStatusCode());

                assertEquals("invalid_token", DPoPTokenError.INVALID_TOKEN.getCode());
                assertEquals("Invalid access token", DPoPTokenError.INVALID_TOKEN.getDescription());
                assertEquals(401, DPoPTokenError.INVALID_TOKEN.getHTTPStatusCode());

                assertEquals("insufficient_scope", DPoPTokenError.INSUFFICIENT_SCOPE.getCode());
                assertEquals("Insufficient scope", DPoPTokenError.INSUFFICIENT_SCOPE.getDescription());
                assertEquals(403, DPoPTokenError.INSUFFICIENT_SCOPE.getHTTPStatusCode());

                assertEquals("invalid_dpop_proof", DPoPTokenError.INVALID_DPOP_PROOF.getCode());
                assertEquals("Invalid DPoP proof", DPoPTokenError.INVALID_DPOP_PROOF.getDescription());
                assertEquals(401, DPoPTokenError.INVALID_DPOP_PROOF.getHTTPStatusCode());

                assertEquals("use_dpop_nonce", DPoPTokenError.USE_DPOP_NONCE.getCode());
                assertEquals("Use of DPoP nonce required", DPoPTokenError.USE_DPOP_NONCE.getDescription());
                assertEquals(401, DPoPTokenError.INVALID_DPOP_PROOF.getHTTPStatusCode());
        }


        @Test
        void minimalConstructor()
                throws Exception {

                String code = "invalid_request";
                String description = "Invalid request";
                DPoPTokenError error = new DPoPTokenError(code, description);
                assertEquals(AccessTokenType.DPOP, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());
                assertNull(error.getJWSAlgorithms());

                String wwwHeader = error.toWWWAuthenticateHeader();
                assertEquals("DPoP error=\"invalid_request\", error_description=\"Invalid request\"", wwwHeader);

                error = DPoPTokenError.parse(wwwHeader);

                assertEquals(AccessTokenType.DPOP, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());
                assertNull(error.getJWSAlgorithms());
        }


        @Test
        void partConstructor()
                throws Exception {

                String code = "invalid_request";
                String description = "Invalid request";
                int statusCode = 400;
                DPoPTokenError error = new DPoPTokenError(code, description, statusCode);
                assertEquals(AccessTokenType.DPOP, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(400, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());
                assertNull(error.getJWSAlgorithms());

                String wwwHeader = error.toWWWAuthenticateHeader();
                assertEquals("DPoP error=\"invalid_request\", error_description=\"Invalid request\"", wwwHeader);

                error = DPoPTokenError.parse(wwwHeader);
                assertEquals(AccessTokenType.DPOP, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertNull(error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertNull(error.getRealm());
                assertNull(error.getScope());
                assertNull(error.getJWSAlgorithms());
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
                Set<JWSAlgorithm> jwsAlgs = new HashSet<>(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.ES256));
                DPoPTokenError error = new DPoPTokenError(code, description, statusCode, uri, realm, scope, jwsAlgs);
                assertEquals(AccessTokenType.DPOP, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertEquals(uri, error.getURI());
                assertEquals(400, error.getHTTPStatusCode());
                assertEquals(realm, error.getRealm());
                assertEquals(scope, error.getScope());
                assertEquals(jwsAlgs, error.getJWSAlgorithms());

                String wwwHeader = error.toWWWAuthenticateHeader();
                assertEquals("DPoP realm=\"c2id.com\", error=\"invalid_request\", error_description=\"Invalid request\", error_uri=\"https://c2id.com/errors/invalid_request\", scope=\"read write\", algs=\"ES256 RS256\"", wwwHeader);

                error = DPoPTokenError.parse(wwwHeader);

                assertEquals(AccessTokenType.DPOP, error.getScheme());
                assertEquals(code, error.getCode());
                assertEquals(description, error.getDescription());
                assertEquals(uri, error.getURI());
                assertEquals(0, error.getHTTPStatusCode());
                assertEquals(realm, error.getRealm());
                assertEquals(scope, error.getScope());
                assertEquals(jwsAlgs, error.getJWSAlgorithms());
        }


        @Test
        void serializeAndParseWWWAuthHeader()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.INVALID_TOKEN.setRealm("example.com");

                assertEquals("example.com", error.getRealm());
                assertEquals("invalid_token", error.getCode());

                String wwwAuth = error.toWWWAuthenticateHeader();

                error = DPoPTokenError.parse(wwwAuth);

                assertEquals("example.com", error.getRealm());
                assertEquals("invalid_token", error.getCode());
        }


        @Test
        void nullRealm() {

                DPoPTokenError error = DPoPTokenError.INVALID_REQUEST.setRealm(null);

                assertNull(error.getRealm());
        }


        @Test
        void noErrorCode()
                throws Exception {

                String wwwAuth = "DPoP realm=\"example.com\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwAuth);

                assertEquals(DPoPTokenError.MISSING_TOKEN, error);

                assertEquals("example.com", error.getRealm());
                assertNull(error.getCode());
        }


        @Test
        void emptyRealm()
                throws Exception {

                String wwwAuth = "DPoP realm=\"\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwAuth);

                assertEquals(DPoPTokenError.MISSING_TOKEN, error);

                assertEquals("", error.getRealm());
                assertNull(error.getCode());
        }


        @Test
        void blankRealm()
                throws Exception {

                String wwwAuth = "DPoP realm=\" \"";

                DPoPTokenError error = DPoPTokenError.parse(wwwAuth);

                assertEquals(DPoPTokenError.MISSING_TOKEN, error);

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

                String wwwAuth = "DPoP realm=\"" + sb + "\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwAuth);

                assertEquals(DPoPTokenError.MISSING_TOKEN, error);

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

                String wwwAuth = "DPoP realm=\"" + sb + "\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwAuth);

                assertEquals(DPoPTokenError.MISSING_TOKEN, error);
                assertNull(error.getRealm(), "Too long, not parsed");
                assertNull(error.getCode());
        }


        @Test
        void insufficientScope()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.INSUFFICIENT_SCOPE;
                error = error.setScope(Scope.parse("offline_access"));

                String wwwAuth = error.toWWWAuthenticateHeader();

                error = DPoPTokenError.parse(wwwAuth);

                assertEquals(Scope.parse("offline_access"), error.getScope());
        }


        @Test
        void setDescription() {

                assertEquals("description", DPoPTokenError.INSUFFICIENT_SCOPE.setDescription("description").getDescription());
        }


        @Test
        void appendDescription() {

                assertEquals("Insufficient scope: offline_access", DPoPTokenError.INSUFFICIENT_SCOPE.appendDescription(": offline_access").getDescription());
        }


        @Test
        void setHTTPStatusCode() {

                assertEquals(400, DPoPTokenError.INSUFFICIENT_SCOPE.setHTTPStatusCode(400).getHTTPStatusCode());
        }


        @Test
        void setURI()
                throws Exception {

                URI uri = new URI("https://example.com");

                assertEquals(uri, DPoPTokenError.INSUFFICIENT_SCOPE.setURI(uri).getURI());
        }


        @Test
        void setJWSAlgorithms() {

                Set<JWSAlgorithm> jwsAlgorithms = new HashSet<>(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.ES256));

                assertEquals(jwsAlgorithms, DPoPTokenError.INVALID_TOKEN.setJWSAlgorithms(jwsAlgorithms).getJWSAlgorithms());
        }


        @Test
        void setJWSAlgorithmsNull() {

                assertNull(DPoPTokenError.INVALID_TOKEN.setJWSAlgorithms(null).getJWSAlgorithms());
        }


        @Test
        void parseInvalidTokenHeader()
                throws Exception {

                String header = "DPoP error=\"invalid_token\", error_description=\"Invalid access token\"";

                DPoPTokenError error = DPoPTokenError.parse(header);

                assertEquals(DPoPTokenError.INVALID_TOKEN, error);
                assertEquals("Invalid access token", error.getDescription());
                assertNull(error.getURI());
                assertNull(error.getRealm());
        }


        // see https://bitbucket.org/connect2id/oauth-2.0-sdk-with-openid-connect-extensions/issues/197/userinfo-error-response-by-google-not
        @Test
        void parseGoogleDPoPTokenError()
                throws Exception {

                String header = "DPoP realm=\"https://acounts.google.com/\", error=invalid_token";

                DPoPTokenError error = DPoPTokenError.parse(header);
                assertEquals(DPoPTokenError.INVALID_TOKEN, error);
                assertEquals("invalid_token", error.getCode());
                assertNull(error.getDescription());
                assertNull(error.getURI());
                assertEquals("https://acounts.google.com/", error.getRealm());
        }


        // see https://bitbucket.org/connect2id/oauth-2.0-sdk-with-openid-connect-extensions/issues/197/userinfo-error-response-by-google-not
        @Test
        void parseGoogleDPoPTokenErrorExtended()
                throws Exception {

                String header = "DPoP realm=\"https://acounts.google.com/\", error=invalid_token, error_description=\"Invalid access token\"";

                DPoPTokenError error = DPoPTokenError.parse(header);
                assertEquals(DPoPTokenError.INVALID_TOKEN, error);
                assertEquals("invalid_token", error.getCode());
                assertEquals("Invalid access token", error.getDescription());
                assertNull(error.getURI());
                assertEquals("https://acounts.google.com/", error.getRealm());
        }


        @Test
        void realmWithEscapeDoubleQuotes()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.INVALID_TOKEN.setRealm("\"my-realm\"");

                assertEquals("\"my-realm\"", error.getRealm());

                String wwwAuthHeader = error.toWWWAuthenticateHeader();

                assertEquals("DPoP realm=\"\\\"my-realm\\\"\", error=\"invalid_token\", error_description=\"Invalid access token\"", wwwAuthHeader);

                DPoPTokenError parsed = DPoPTokenError.parse(wwwAuthHeader);

                assertEquals(error.getRealm(), parsed.getRealm());
        }


        @Test
        void invalidCharsInErrorCode() {

                try {
                        new DPoPTokenError("\"invalid_token\"", null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("Illegal char(s) in code, see RFC 6749, section 5.2", e.getMessage());
                }
        }


        @Test
        void invalidCharsInErrorDescription() {

                try {
                        new DPoPTokenError("invalid_token", "Invalid token: \"abc\"");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("Illegal char(s) in description, see RFC 6749, section 5.2", e.getMessage());
                }
        }


        @Test
        void invalidCharsInScope() {

                try {
                        DPoPTokenError.INSUFFICIENT_SCOPE.setScope(new Scope("read", "\"write\""));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The scope contains illegal characters, see RFC 6750, section 3", e.getMessage());
                }
        }


        @Test
        void parseWWWAuthenticateHeaderInvalidCharsInErrorCode()
                throws Exception {

                // skip invalid error code
                assertNull(DPoPTokenError.parse("DPoP error=\"\"invalid token\"").getCode());
        }


        @Test
        void ignoreParseInvalidErrorURI()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.parse("DPoP error=invalid_token, error_uri=\"a b c\"");

                assertEquals(DPoPTokenError.INVALID_TOKEN.getCode(), error.getCode());
                assertNull(error.getURI());
        }


        // Test lenient parsing with comma after DPoP
        //  https://tools.ietf.org/html/rfc6750#section-3.1
        @Test
        void parseWithCommaAfterBearer()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.parse("DPoP, error=\"invalid_token\", error_description=\"The Token was expired\"");
                assertEquals("invalid_token", error.getCode());
                assertEquals("The Token was expired", error.getDescription());
                assertNull(error.getRealm());
                assertNull(error.getScope());
                assertEquals(0, error.getHTTPStatusCode(), "HTTP status code not known"); // Not known
        }


        @Test
        void parseEmptyAlgs()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.parse("DPoP algs=\"\"");
                assertNull(error.getJWSAlgorithms());
        }


        @Test
        void parseOneAlg()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.parse("DPoP algs=\"RS256\"");
                assertEquals(Collections.singleton(JWSAlgorithm.RS256), error.getJWSAlgorithms());
        }


        @Test
        void parseTwoAlgs()
                throws Exception {

                DPoPTokenError error = DPoPTokenError.parse("DPoP algs=\"RS256 ES256\"");
                assertEquals(new HashSet<>(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.ES256)), error.getJWSAlgorithms());
        }


        @Test
        void rfcExample()
                throws Exception {

                String wwwHeader = "DPoP error=\"invalid_token\", error_description=\"Invalid DPoP key binding\", algs=\"ES256\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwHeader);
                assertNull(error.getRealm());
                assertEquals(DPoPTokenError.INVALID_TOKEN.getCode(), error.getCode());
                assertEquals("Invalid DPoP key binding", error.getDescription());
                assertEquals(Collections.singleton(JWSAlgorithm.ES256), error.getJWSAlgorithms());
        }


        @Test
        void rfcExampleAlgs()
                throws Exception {

                String wwwHeader = "DPoP algs=\"ES256 PS256\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwHeader);
                assertNull(error.getRealm());
                assertNull(error.getCode());
                assertEquals(new HashSet<>(Arrays.asList(JWSAlgorithm.ES256, JWSAlgorithm.PS256)), error.getJWSAlgorithms());
        }


        @Test
        void parseRFCExampleAlgsDeprecated()
                throws Exception {

                String wwwHeader = "DPoP realm=\"WallyWorld\", algs=\"ES256 PS256\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwHeader);
                assertEquals("WallyWorld", error.getRealm());
                assertNull(error.getCode());
                assertEquals(new HashSet<>(Arrays.asList(JWSAlgorithm.ES256, JWSAlgorithm.PS256)), error.getJWSAlgorithms());
        }


        @Test
        void parseRFCExampleWithNonce()
                throws Exception {

                String wwwHeader = "DPoP error=\"use_dpop_nonce\", error_description=\"Resource server requires nonce in DPoP proof\"";

                DPoPTokenError error = DPoPTokenError.parse(wwwHeader);
                assertNull(error.getRealm());
                assertEquals(DPoPTokenError.USE_DPOP_NONCE, error);
                assertEquals(DPoPTokenError.USE_DPOP_NONCE.getCode(), error.getCode());
                assertEquals("Resource server requires nonce in DPoP proof", error.getDescription());
                assertNull(error.getJWSAlgorithms());
        }
}
