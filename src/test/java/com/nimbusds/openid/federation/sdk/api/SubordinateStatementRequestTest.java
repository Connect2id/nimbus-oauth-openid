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
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URL;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateStatementRequestTest {


        private static final EntityID AUTHORITY = new EntityID("https://openid.sunet.se");


        private static final URI ENDPOINT = URI.create("https://openid.sunet.se/federation_api_endpoint");


        private static final Subject SUBJECT = new Subject("https://https://ntnu.andreas.labs.uninett.no/");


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
                                new ClientID(SUBJECT),
                                URI.create(AUTHORITY.getValue()),
                                JWSAlgorithm.RS256,
                                CLIENT_JWK.toPrivateKey(),
                                CLIENT_JWK.getKeyID(),
                                null);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void constructor()
                throws Exception {

                for (SubordinateStatementRequest request: Arrays.asList(
                        new SubordinateStatementRequest(ENDPOINT, SUBJECT),
                        new SubordinateStatementRequest(ENDPOINT, new EntityID(SUBJECT)))) {

                        assertEquals(ENDPOINT, request.getEndpointURI());
                        assertNull(request.getPrivateKeyJWT());
                        assertEquals(SUBJECT, request.getSubject());
                        assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());

                        HTTPRequest httpRequest = request.toHTTPRequest();
                        assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                        assertNull(httpRequest.getEntityContentType());
                        assertTrue(httpRequest.getURI().toString().startsWith(ENDPOINT.toString()));
                        Map<String, List<String>> params = httpRequest.getQueryStringParameters();
                        assertEquals(Collections.singletonList(SUBJECT.getValue()), params.get("sub"));
                        assertEquals(1, params.size());

                        request = SubordinateStatementRequest.parse(httpRequest);
                        assertEquals(ENDPOINT, request.getEndpointURI());
                        assertNull(request.getPrivateKeyJWT());
                        assertEquals(SUBJECT, request.getSubject());
                        assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                }
        }


        @Test
        void constructorWithPrivateKeyJWT()
                throws Exception {

                for (SubordinateStatementRequest request: Arrays.asList(
                        new SubordinateStatementRequest(ENDPOINT, PRIVATE_KEY_JWT, SUBJECT),
                        new SubordinateStatementRequest(ENDPOINT, PRIVATE_KEY_JWT, new EntityID(SUBJECT)))) {
                        assertEquals(ENDPOINT, request.getEndpointURI());
                        assertEquals(SUBJECT, request.getSubject());
                        assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());

                        HTTPRequest httpRequest = request.toHTTPRequest();
                        assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                        assertEquals(ContentType.APPLICATION_URLENCODED, httpRequest.getEntityContentType());
                        assertTrue(httpRequest.getURI().toString().startsWith(ENDPOINT.toString()));
                        assertTrue(httpRequest.getQueryStringParameters().isEmpty());
                        Map<String, List<String>> params = httpRequest.getBodyAsFormParameters();
                        assertEquals(Collections.singletonList(SUBJECT.getValue()), params.get("sub"));
                        assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE),
                                     params.get("client_assertion_type"));
                        assertEquals(Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()),
                                     params.get("client_assertion"));
                        assertEquals(3, params.size());

                        request = SubordinateStatementRequest.parse(httpRequest);
                        assertEquals(ENDPOINT, request.getEndpointURI());
                        assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                                     request.getPrivateKeyJWT().getClientAssertion().serialize());
                        assertEquals(SUBJECT, request.getSubject());
                        assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());

                        // POST
                        request = SubordinateStatementRequest.parse(HTTPRequest.Method.POST, request.toParameters());
                        assertNull(request.getEndpointURI());
                        assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                                     request.getPrivateKeyJWT().getClientAssertion().serialize());
                        assertEquals(SUBJECT, request.getSubject());
                        assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());

                        // With GET private_key_jwt is ignored
                        request = SubordinateStatementRequest.parse(HTTPRequest.Method.GET, request.toParameters());
                        assertNull(request.getEndpointURI());
                        assertNull(request.getPrivateKeyJWT());
                        assertEquals(SUBJECT, request.getSubject());
                        assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                }
        }


        @Test
        void parseMissingSub() {

                try {
                        SubordinateStatementRequest.parse(
                                HTTPRequest.Method.GET,
                                Collections.emptyMap());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
        }


        @Test
        void parseNotGETNotPOST()
                throws Exception {

                try {
                        SubordinateStatementRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT,
                                                                          new URL("https://c2id.com/federation")));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
                }
        }
}