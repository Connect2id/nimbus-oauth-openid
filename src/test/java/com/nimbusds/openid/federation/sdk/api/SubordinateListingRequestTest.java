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
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateListingRequestTest {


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


        private static final TrustMarkType TRUST_MARK_ID = new TrustMarkType("tm-1");


        @Test
        void lifeCycle()
                throws Exception {

                SubordinateListingRequest request = new SubordinateListingRequest(ENDPOINT);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());

                assertTrue(request.toParameters().isEmpty());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());

                request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());
        }


        @Test
        void lifeCycleWithEntityType()
                throws Exception {

                EntityType entityType = EntityType.OPENID_PROVIDER;
                SubordinateListingRequest request = new SubordinateListingRequest(
                        ENDPOINT,
                        Collections.singleton(entityType),
                        false,
                        null,
                        false);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Collections.singletonList(entityType.getValue()), params.get("entity_type"));
                assertEquals(1, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                params = httpRequest.getQueryStringParameters();
                assertEquals(Collections.singletonList(entityType.getValue()), params.get("entity_type"));
                assertEquals(1, params.size());

                request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(Collections.singleton(entityType), request.getEntityTypes());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());
        }


        @Test
        void lifeCycleWithTrustMarkParams()
                throws Exception {

                Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));
                SubordinateListingRequest request = new SubordinateListingRequest(
                        ENDPOINT,
                        entityTypes,
                        true,
                        TRUST_MARK_ID,
                        false);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_type"));
                assertEquals(3, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                params = httpRequest.getQueryStringParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_type"));
                assertEquals(3, params.size());

                request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());
        }


        @Test
        void lifeCycleWithIntermediateParam()
                throws Exception {

                SubordinateListingRequest request = new SubordinateListingRequest(
                        ENDPOINT,
                        null,
                        false,
                        null,
                        true);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertTrue(request.intermediateEntitiesOnly());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(1, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                params = httpRequest.getQueryStringParameters();
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(1, params.size());

                request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertTrue(request.intermediateEntitiesOnly());
        }


        @Test
        void lifeCycleWithMultipleEntityTypes()
                throws Exception {

                Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(
                        EntityType.OPENID_PROVIDER,
                        EntityType.OPENID_RELYING_PARTY,
                        EntityType.FEDERATION_ENTITY));
                SubordinateListingRequest request = new SubordinateListingRequest(
                        ENDPOINT,
                        entityTypes,
                        false,
                        null,
                        false);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(1, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                params = httpRequest.getQueryStringParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(1, params.size());

                request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());
        }


        @Test
        void lifeCycleWithAllParameters()
                throws Exception {

                Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));
                SubordinateListingRequest request = new SubordinateListingRequest(
                        ENDPOINT,
                        entityTypes,
                        true,
                        TRUST_MARK_ID,
                        true);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
                assertTrue(request.intermediateEntitiesOnly());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(4, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                params = httpRequest.getQueryStringParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(4, params.size());

                request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
                assertTrue(request.intermediateEntitiesOnly());
        }


        @Test
        void lifeCycleWithPrivateKeyJWTWithAllParameters()
                throws Exception {

                Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));
                SubordinateListingRequest request = new SubordinateListingRequest(
                        ENDPOINT,
                        PRIVATE_KEY_JWT,
                        entityTypes,
                        true,
                        TRUST_MARK_ID,
                        true);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT, request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
                assertTrue(request.intermediateEntitiesOnly());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE), params.get("client_assertion_type"));
                assertEquals(Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()), params.get("client_assertion"));
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(6, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());
                params = httpRequest.getBodyAsFormParameters();
                assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE), params.get("client_assertion_type"));
                assertEquals(Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()), params.get("client_assertion"));
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(6, params.size());

                request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(), request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
                assertTrue(request.intermediateEntitiesOnly());
        }


        @Test
        void parseUnsupportedMethod() {

                try {
                        SubordinateListingRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
                }
        }


        @Test
        void parseWithTrustMarkedFalse()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("trust_marked=false");

                SubordinateListingRequest request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());
        }


        @Test
        void parseWithIntermediateFalse()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("intermediate=false");

                SubordinateListingRequest request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());
        }


        @Test
        void parseWithEmptyEntityTypeValues()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("entity_type=&entity_type=" + EntityType.OPENID_PROVIDER.getValue());

                SubordinateListingRequest request = SubordinateListingRequest.parse(httpRequest);

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(Collections.singleton(EntityType.OPENID_PROVIDER), request.getEntityTypes());
                assertFalse(request.trustMarkedOnly());
                assertNull(request.getTrustMarkType());
                assertFalse(request.intermediateEntitiesOnly());
        }


        @Test
        void toHTTPRequestWithAllParameters() {

                Set<EntityType> entityTypes = new HashSet<>(Collections.singletonList(EntityType.OPENID_PROVIDER));
                SubordinateListingRequest request = new SubordinateListingRequest(
                        ENDPOINT,
                        entityTypes,
                        true,
                        TRUST_MARK_ID,
                        true);

                HTTPRequest httpRequest = request.toHTTPRequest();

                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());

                Map<String, List<String>> params = httpRequest.getQueryStringParameters();
                assertEquals(Collections.singletonList(EntityType.OPENID_PROVIDER.getValue()), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(4, params.size());
        }
}
