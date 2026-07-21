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
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class HistoricalKeysRequestTest {


        private static final URI ENDPOINT = URI.create("https://openid.sunet.se/historical_keys");


        private static final RSAKey CLIENT_JWK;


        private static final PrivateKeyJWT PRIVATE_KEY_JWT;


        static {
                try {
                        CLIENT_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .generate();
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }

                try {
                        PRIVATE_KEY_JWT = new PrivateKeyJWT(
                                new ClientID("https://rp.example.com"),
                                ENDPOINT,
                                JWSAlgorithm.RS256,
                                CLIENT_JWK.toPrivateKey(),
                                CLIENT_JWK.getKeyID(),
                                null);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void lifecycle()
                throws Exception {

                HistoricalKeysRequest request = new HistoricalKeysRequest(ENDPOINT);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());

                Map<String, List<String>> params = request.toParameters();
                assertTrue(params.isEmpty());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());

                request = HistoricalKeysRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
        }


        @Test
        void constructorWithPrivateKeyJWT()
                throws Exception {

                HistoricalKeysRequest request = new HistoricalKeysRequest(ENDPOINT, PRIVATE_KEY_JWT);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT, request.getPrivateKeyJWT());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED, httpRequest.getEntityContentType());
                assertTrue(httpRequest.getURI().toString().startsWith(ENDPOINT.toString()));
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());
                Map<String, List<String>> params = httpRequest.getBodyAsFormParameters();
                assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE),
                             params.get("client_assertion_type"));
                assertEquals(Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()),
                             params.get("client_assertion"));
                assertEquals(2, params.size());

                request = HistoricalKeysRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                             request.getPrivateKeyJWT().getClientAssertion().serialize());

                // POST
                request = HistoricalKeysRequest.parse(HTTPRequest.Method.POST, request.toParameters());
                assertNull(request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                             request.getPrivateKeyJWT().getClientAssertion().serialize());

                // With GET private_key_jwt is ignored
                request = HistoricalKeysRequest.parse(HTTPRequest.Method.GET, request.toParameters());
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
        }


        @Test
        void constructorNullEndpoint() {

                HistoricalKeysRequest request = new HistoricalKeysRequest(null);
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());

                Map<String, List<String>> params = request.toParameters();
                assertTrue(params.isEmpty());
        }


        @Test
        void parseUnsupportedMethod() {

                try {
                        HistoricalKeysRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
                }
        }


        @Test
        void toHTTPRequestVerifyURIConstruction() {

                HistoricalKeysRequest request = new HistoricalKeysRequest(ENDPOINT);

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());

                assertEquals(ENDPOINT.getScheme(), httpRequest.getURI().getScheme());
                assertEquals(ENDPOINT.getHost(), httpRequest.getURI().getHost());
                assertEquals(ENDPOINT.getPath(), httpRequest.getURI().getPath());
                assertNull(httpRequest.getBody());
        }
}
