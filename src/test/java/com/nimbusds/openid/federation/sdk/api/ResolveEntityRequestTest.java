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


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;


class ResolveEntityRequestTest {


        private static final EntityID ANCHOR = new EntityID("https://swamid.se");


        private static final EntityID AUTHORITY = new EntityID("https://openid.sunet.se");


        private static final URI ENDPOINT = URI.create("https://openid.sunet.se/resolve");


        private static final Subject SUBJECT = new Subject("https://idp.umu.se/openid");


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

                EntityType entityType = EntityType.OPENID_PROVIDER;

                ResolveEntityRequest request = new ResolveEntityRequest(
                        ENDPOINT,
                        SUBJECT,
                        ANCHOR,
                        Collections.singleton(entityType)
                );

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(SUBJECT.getValue(), MultivaluedMapUtils.getFirstValue(params, "sub"));
                assertEquals(ANCHOR.getValue(), MultivaluedMapUtils.getFirstValue(params, "trust_anchor"));
                assertEquals(Collections.singletonList(entityType.getValue()), params.get("entity_type"));
                assertEquals(3, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertTrue(httpRequest.getURL().toString().startsWith(ENDPOINT.toURL().toString()));
                assertEquals(params, httpRequest.getQueryStringParameters());

                request = ResolveEntityRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());

                request = ResolveEntityRequest.parse(HTTPRequest.Method.GET, params);
                assertNull(request.getEndpointURI());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());
        }


        @Test
        void lifeCycleWithPrivateKeyJWT()
                throws Exception {

                EntityType entityType = EntityType.OPENID_PROVIDER;

                ResolveEntityRequest request = new ResolveEntityRequest(
                        ENDPOINT,
                        PRIVATE_KEY_JWT,
                        SUBJECT,
                        ANCHOR,
                        Collections.singleton(entityType)
                );

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(PrivateKeyJWT.CLIENT_ASSERTION_TYPE, MultivaluedMapUtils.getFirstValue(params, "client_assertion_type"));
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(), MultivaluedMapUtils.getFirstValue(params, "client_assertion"));
                assertEquals(SUBJECT.getValue(), MultivaluedMapUtils.getFirstValue(params, "sub"));
                assertEquals(ANCHOR.getValue(), MultivaluedMapUtils.getFirstValue(params, "trust_anchor"));
                assertEquals(Collections.singletonList(entityType.getValue()), params.get("entity_type"));
                assertEquals(5, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertTrue(httpRequest.getURL().toString().startsWith(ENDPOINT.toURL().toString()));
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());
                assertEquals(params, httpRequest.getBodyAsFormParameters());

                request = ResolveEntityRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(), request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());

                request = ResolveEntityRequest.parse(HTTPRequest.Method.POST, params);
                assertNull(request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(), request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());

                // With GET private_key_jwt is ignored
                request = ResolveEntityRequest.parse(HTTPRequest.Method.GET, params);
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());
        }


        @Test
        void lifeCycleEntityTypeNotSpecified()
                throws Exception {

                ResolveEntityRequest request = new ResolveEntityRequest(
                        ENDPOINT,
                        SUBJECT,
                        ANCHOR,
                        null
                );

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertTrue(request.getEntityTypes().isEmpty());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(SUBJECT.getValue(), MultivaluedMapUtils.getFirstValue(params, "sub"));
                assertEquals(ANCHOR.getValue(), MultivaluedMapUtils.getFirstValue(params, "trust_anchor"));
                assertEquals(2, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertTrue(httpRequest.getURL().toString().startsWith(ENDPOINT.toURL().toString()));
                assertEquals(params, httpRequest.getQueryStringParameters());

                request = ResolveEntityRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertTrue(request.getEntityTypes().isEmpty());

                request = ResolveEntityRequest.parse(HTTPRequest.Method.GET, params);
                assertNull(request.getEndpointURI());
                assertEquals(SUBJECT, request.getSubject());
                assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
                assertEquals(ANCHOR, request.getTrustAnchor());
                assertTrue(request.getEntityTypes().isEmpty());
        }


        @Test
        void lifeCycleMultipleEntityTypes()
                throws Exception {

                Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(
                        EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));

                ResolveEntityRequest request = new ResolveEntityRequest(
                        ENDPOINT,
                        SUBJECT,
                        ANCHOR,
                        entityTypes
                );

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(entityTypes, request.getEntityTypes());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(3, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals(params, httpRequest.getQueryStringParameters());

                request = ResolveEntityRequest.parse(httpRequest);
                assertEquals(entityTypes, request.getEntityTypes());

                request = ResolveEntityRequest.parse(HTTPRequest.Method.GET, params);
                assertEquals(entityTypes, request.getEntityTypes());

                request = ResolveEntityRequest.parse(HTTPRequest.Method.POST, params);
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
        }


        @Test
        void parseNotGETNotPOST() {

                try {
                        ResolveEntityRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
                }
        }


        @Test
        void parseMissingSubject() {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("ANCHOR=https%3A%2F%2Fswamid.se&type=openid_provider");

                try {
                        ResolveEntityRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
        }


        @Test
        void parseMissingAnchor() {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("sub=https%3A%2F%2Fidp.umu.se%2Fopenid&type=openid_provider");

                try {
                        ResolveEntityRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_anchor", e.getMessage());
                }
        }
}
