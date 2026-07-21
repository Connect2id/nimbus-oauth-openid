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
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkRequestTest {


        private static final TrustMarkType TRUST_MARK_TYPE = new TrustMarkType("https://example.com/trustmark/001");


        private static final EntityID AUTHORITY = new EntityID("https://ta.example.com");


        private static final URI ENDPOINT = URI.create("https://ta.example.com/trust_mark");


        private static final Subject SUBJECT = new Subject("https://rp.example.com");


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
        void lifeCycle()
                throws Exception {

                TrustMarkRequest request = new TrustMarkRequest(ENDPOINT, TRUST_MARK_TYPE, SUBJECT);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());

                assertFalse(request.requiresPOST());

                Map<String, List<String>> params = request.toParameters();

                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("https://rp.example.com"), params.get("sub"));
                assertEquals(2, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertNull(httpRequest.getEntityContentType());
                assertEquals(params, httpRequest.getQueryStringParameters());

                request = TrustMarkRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());

                request = TrustMarkRequest.parse(HTTPRequest.Method.GET, params);
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());
        }


        @Test
        void constructorWithPrivateKeyJWT()
                throws Exception {

                TrustMarkRequest request = new TrustMarkRequest(ENDPOINT, PRIVATE_KEY_JWT, TRUST_MARK_TYPE, SUBJECT);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT, request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());

                assertTrue(request.requiresPOST());

                Map<String, List<String>> params = request.toParameters();

                assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE), params.get("client_assertion_type"));
                assertEquals(Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()), params.get("client_assertion"));
                assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("https://rp.example.com"), params.get("sub"));
                assertEquals(4, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED, httpRequest.getEntityContentType());
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());
                assertEquals(params, httpRequest.getBodyAsFormParameters());

                request = TrustMarkRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(), request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());

                // POST
                request = TrustMarkRequest.parse(HTTPRequest.Method.POST, params);
                assertNull(request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(), request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());

                // With GET private_key_jwt is ignored
                request = TrustMarkRequest.parse(HTTPRequest.Method.GET, params);
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());
        }


        @Test
        void constructorNullEndpoint() {
                TrustMarkRequest request = new TrustMarkRequest(null, TRUST_MARK_TYPE, SUBJECT);
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(SUBJECT.getValue(), request.getSubjectEntityID().getValue());
        }


        @Test
        void constructorNullTrustMarkType() {
                assertThrows(NullPointerException.class, ()->{
                        new TrustMarkRequest(ENDPOINT, null, SUBJECT);
                });
        }


        @Test
        void constructorNullSubject() {
                assertThrows(NullPointerException.class, ()->{
                        new TrustMarkRequest(ENDPOINT, TRUST_MARK_TYPE, null);
                });
        }


        @Test
        void parseMissingTrustMarkType() {
                Map<String, List<String>> params = new HashMap<>();
                params.put("sub", Collections.singletonList("https://entity.example.com"));

                try {
                        TrustMarkRequest.parse(HTTPRequest.Method.GET, params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark_type", e.getMessage());
                }
        }


        @Test
        void parseBlankTrustMarkType() {
                Map<String, List<String>> params = new HashMap<>();
                params.put("trust_mark_type", Collections.singletonList(""));
                params.put("sub", Collections.singletonList("https://entity.example.com"));

                try {
                        TrustMarkRequest.parse(HTTPRequest.Method.GET, params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark_type", e.getMessage());
                }
        }


        @Test
        void parseMissingSub() {
                Map<String, List<String>> params = new HashMap<>();
                params.put("trust_mark_type", Collections.singletonList("https://example.com/trustmark/001"));

                try {
                        TrustMarkRequest.parse(HTTPRequest.Method.GET, params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
        }


        @Test
        void parseBlankSub() {
                Map<String, List<String>> params = new HashMap<>();
                params.put("trust_mark_type", Collections.singletonList("https://example.com/trustmark/001"));
                params.put("sub", Collections.singletonList(""));

                try {
                        TrustMarkRequest.parse(HTTPRequest.Method.GET, params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
        }


        @Test
        void parseFromHTTPRequestInvalidMethod()
                throws Exception {
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.PUT,
                                                          new URI("https://example.com/trust_mark?trust_mark_type=https://example.com/trustmark/001&sub=https://entity.example.com"));

                try {
                        TrustMarkRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
                }
        }
}