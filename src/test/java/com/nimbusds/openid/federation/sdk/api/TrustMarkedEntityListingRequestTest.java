/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2024, Connect2id Ltd and contributors.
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
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkedEntityListingRequestTest {


        private static final URI ENDPOINT = URI.create("https://openid.sunet.se/trust_marks/list");


        private static final TrustMarkType TRUST_MARK_TYPE = new TrustMarkType("tm-1");


        private static final Subject SUB = new Subject("https://rp.example.com");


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
                                new ClientID(SUB),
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

                TrustMarkedEntityListingRequest request = new TrustMarkedEntityListingRequest(
                        ENDPOINT,
                        TRUST_MARK_TYPE,
                        null);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertNull(request.getSubject());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(1, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                params = httpRequest.getQueryStringParameters();
                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(1, params.size());

                request = TrustMarkedEntityListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertNull(request.getSubject());
        }


        @Test
        void lifecycleWithSubject()
                throws Exception {

                TrustMarkedEntityListingRequest request = new TrustMarkedEntityListingRequest(
                        ENDPOINT,
                        TRUST_MARK_TYPE,
                        SUB);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUB, request.getSubject());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList(SUB.getValue()), params.get("sub"));
                assertEquals(2, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                params = httpRequest.getQueryStringParameters();
                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList(SUB.getValue()), params.get("sub"));
                assertEquals(2, params.size());

                request = TrustMarkedEntityListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUB, request.getSubject());
        }


        @Test
        void constructorWithPrivateKeyJWT()
                throws Exception {

                TrustMarkedEntityListingRequest request = new TrustMarkedEntityListingRequest(
                        ENDPOINT,
                        PRIVATE_KEY_JWT,
                        TRUST_MARK_TYPE,
                        SUB);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT, request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUB, request.getSubject());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED, httpRequest.getEntityContentType());
                assertTrue(httpRequest.getURI().toString().startsWith(ENDPOINT.toString()));
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());
                Map<String, List<String>> params = httpRequest.getBodyAsFormParameters();
                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList(SUB.getValue()), params.get("sub"));
                assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE),
                             params.get("client_assertion_type"));
                assertEquals(Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()),
                             params.get("client_assertion"));
                assertEquals(4, params.size());

                request = TrustMarkedEntityListingRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                             request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUB, request.getSubject());

                // POST
                request = TrustMarkedEntityListingRequest.parse(HTTPRequest.Method.POST, request.toParameters());
                assertNull(request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                             request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUB, request.getSubject());

                // With GET private_key_jwt is ignored
                request = TrustMarkedEntityListingRequest.parse(HTTPRequest.Method.GET, request.toParameters());
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUB, request.getSubject());
        }


        @Test
        void constructorNullEndpoint() {

                TrustMarkedEntityListingRequest request = new TrustMarkedEntityListingRequest(null, TRUST_MARK_TYPE, SUB);
                assertNull(request.getEndpointURI());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUB, request.getSubject());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList(SUB.getValue()), params.get("sub"));
                assertEquals(2, params.size());
        }


        @Test
        void constructorNullTrustMarkID() {
                assertThrows(NullPointerException.class, ()->{

                        new TrustMarkedEntityListingRequest(
                                ENDPOINT,
                                null,
                                SUB);
                });
        }


        @Test
        void parseUnsupportedMethod() {

                try {
                        TrustMarkedEntityListingRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
                }
        }


        @Test
        void parseMissingTrustMarkType() {

                try {
                        TrustMarkedEntityListingRequest.parse(new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark_type: The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseEmptyTrustMarkType() {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("trust_mark_type=");

                try {
                        TrustMarkedEntityListingRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark_type: The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseBlankTrustMarkType() {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("trust_mark_type=   ");

                try {
                        TrustMarkedEntityListingRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark_type: The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseEmptySubject()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("trust_mark_type=" + TRUST_MARK_TYPE.getValue() + "&sub=");

                TrustMarkedEntityListingRequest request = TrustMarkedEntityListingRequest.parse(httpRequest);

                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertNull(request.getSubject());
        }


        @Test
        void toHTTPRequestVerifyURIConstruction() {

                TrustMarkedEntityListingRequest request = new TrustMarkedEntityListingRequest(
                        ENDPOINT,
                        TRUST_MARK_TYPE,
                        SUB);

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());

                assertEquals(ENDPOINT.getScheme(), httpRequest.getURI().getScheme());
                assertEquals(ENDPOINT.getHost(), httpRequest.getURI().getHost());
                assertEquals(ENDPOINT.getPath(), httpRequest.getURI().getPath());
                assertNull(httpRequest.getBody());
        }
}
