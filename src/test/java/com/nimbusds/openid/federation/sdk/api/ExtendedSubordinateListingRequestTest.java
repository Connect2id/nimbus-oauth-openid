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
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class ExtendedSubordinateListingRequestTest {


        private static final EntityID AUTHORITY = new EntityID("https://openid.sunet.se");


        private static final URI ENDPOINT =
                URI.create("https://openid.sunet.se/federation_extended_list_endpoint");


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
                                new ClientID(AUTHORITY.getValue()),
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
        void minimalLifeCycle()
                throws Exception {

                ExtendedSubordinateListingRequest request =
                        new ExtendedSubordinateListingRequest.Builder(ENDPOINT).build();
                        
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertTrue(request.getTrustMarkTypes().isEmpty());
                assertFalse(request.intermediateEntitiesOnly());
                assertNull(request.getFrom());
                assertNull(request.getLimit());
                assertNull(request.getUpdatedAfter());
                assertNull(request.getUpdatedBefore());
                assertFalse(request.includeAuditTimestamps());
                assertTrue(request.getClaims().isEmpty());

                assertTrue(request.toParameters().isEmpty());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());

                request = ExtendedSubordinateListingRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertTrue(request.getEntityTypes().isEmpty());
                assertFalse(request.trustMarkedOnly());
                assertTrue(request.getTrustMarkTypes().isEmpty());
                assertFalse(request.intermediateEntitiesOnly());
                assertNull(request.getFrom());
                assertNull(request.getLimit());
                assertNull(request.getUpdatedAfter());
                assertNull(request.getUpdatedBefore());
                assertFalse(request.includeAuditTimestamps());
                assertTrue(request.getClaims().isEmpty());
        }


        @Test
        void lifeCycleWithAllParameters()
                throws Exception {

                Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(
                        EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));

                Set<TrustMarkType> trustMarkTypes = new HashSet<>(Arrays.asList(
                        new TrustMarkType("tm-1"), new TrustMarkType("tm-2")));

                Date updatedAfter = DateUtils.fromSecondsSinceEpoch(1_600_000_000L);
                Date updatedBefore = DateUtils.fromSecondsSinceEpoch(1_600_003_600L);
                List<String> claims = Arrays.asList("subordinate_statement", "trust_marks");

                ExtendedSubordinateListingRequest request =
                        new ExtendedSubordinateListingRequest.Builder(ENDPOINT)
                        .entityTypes(entityTypes)
                        .trustMarkedOnly(true)
                        .trustMarkTypes(trustMarkTypes)
                        .intermediateEntitiesOnly(true)
                        .from(new SubordinateListingPageToken("page-2"))
                        .limit(50)
                        .updatedAfter(updatedAfter)
                        .updatedBefore(updatedBefore)
                        .auditTimestamps(true)
                        .claims(claims)
                        .build();

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(trustMarkTypes, request.getTrustMarkTypes());
                assertTrue(request.intermediateEntitiesOnly());
                assertEquals(new SubordinateListingPageToken("page-2"), request.getFrom());
                assertEquals(Integer.valueOf(50), request.getLimit());
                assertEquals(updatedAfter, request.getUpdatedAfter());
                assertEquals(updatedBefore, request.getUpdatedBefore());
                assertTrue(request.includeAuditTimestamps());
                assertEquals(claims, request.getClaims());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                
                assertEquals(new HashSet<>(Arrays.asList("tm-1", "tm-2")),
                        new HashSet<>(params.get("trust_mark_type")));

                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(Collections.singletonList("page-2"), params.get("from"));
                assertEquals(Collections.singletonList("50"), params.get("limit"));
                assertEquals(Collections.singletonList("1600000000"), params.get("updated_after"));
                assertEquals(Collections.singletonList("1600003600"), params.get("updated_before"));
                assertEquals(Collections.singletonList("true"), params.get("audit_timestamps"));
                
                assertEquals(Collections.singletonList("subordinate_statement,trust_marks"),
                        params.get("claims"));

                assertEquals(10, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());

                request = ExtendedSubordinateListingRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(trustMarkTypes, request.getTrustMarkTypes());
                assertTrue(request.intermediateEntitiesOnly());
                assertEquals(new SubordinateListingPageToken("page-2"), request.getFrom());
                assertEquals(Integer.valueOf(50), request.getLimit());
                assertEquals(updatedAfter, request.getUpdatedAfter());
                assertEquals(updatedBefore, request.getUpdatedBefore());
                assertTrue(request.includeAuditTimestamps());
                assertEquals(claims, request.getClaims());
        }


        @Test
        void lifeCycleWithPrivateKeyJWT()
                throws Exception {

                ExtendedSubordinateListingRequest request =
                        new ExtendedSubordinateListingRequest.Builder(ENDPOINT)
                        .privateKeyJWT(PRIVATE_KEY_JWT)
                        .limit(10)
                        .auditTimestamps(true)
                        .build();

                assertEquals(PRIVATE_KEY_JWT, request.getPrivateKeyJWT());

                Map<String, List<String>> params = request.toParameters();
                String clientAssertion = PRIVATE_KEY_JWT.getClientAssertion().serialize();

                assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE),
                        params.get("client_assertion_type"));

                assertEquals(Collections.singletonList(clientAssertion),
                        params.get("client_assertion"));

                assertEquals(Collections.singletonList("10"), params.get("limit"));
                assertEquals(Collections.singletonList("true"), params.get("audit_timestamps"));
                assertEquals(4, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());

                request = ExtendedSubordinateListingRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                
                assertEquals(clientAssertion,
                        request.getPrivateKeyJWT().getClientAssertion().serialize());

                assertEquals(Integer.valueOf(10), request.getLimit());
                assertTrue(request.includeAuditTimestamps());
        }


        @Test
        void baseParametersViaBuilder()
                throws Exception {

                Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(
                        EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));

                Set<TrustMarkType> trustMarkTypes =
                        Collections.singleton(new TrustMarkType("tm-1"));

                ExtendedSubordinateListingRequest request =
                        new ExtendedSubordinateListingRequest.Builder(ENDPOINT)
                        .entityTypes(entityTypes)
                        .trustMarkedOnly(true)
                        .trustMarkTypes(trustMarkTypes)
                        .intermediateEntitiesOnly(true)
                        .build();

                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(entityTypes, request.getEntityTypes());
                assertTrue(request.trustMarkedOnly());
                assertEquals(trustMarkTypes, request.getTrustMarkTypes());
                assertTrue(request.intermediateEntitiesOnly());
                // extended parameters default to unset
                assertNull(request.getFrom());
                assertNull(request.getLimit());
                assertNull(request.getUpdatedAfter());
                assertNull(request.getUpdatedBefore());
                assertFalse(request.includeAuditTimestamps());
                assertTrue(request.getClaims().isEmpty());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
                assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
                assertEquals(Collections.singletonList("tm-1"), params.get("trust_mark_type"));
                assertEquals(Collections.singletonList("true"), params.get("intermediate"));
                assertEquals(4, params.size());

                request = new ExtendedSubordinateListingRequest.Builder(ENDPOINT)
                        .privateKeyJWT(PRIVATE_KEY_JWT)
                        .entityTypes(entityTypes)
                        .trustMarkedOnly(true)
                        .trustMarkTypes(trustMarkTypes)
                        .intermediateEntitiesOnly(true)
                        .build();

                assertEquals(PRIVATE_KEY_JWT, request.getPrivateKeyJWT());
                assertTrue(request.toParameters().containsKey("client_assertion"));
        }


        @Test
        void parseUnsupportedMethod() {

                try {
                        ExtendedSubordinateListingRequest.parse(
                                new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
                                
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]",
                                e.getMessage());
                }
        }


        @Test
        void parseInvalidLimit() {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("limit=abc");

                try {
                        ExtendedSubordinateListingRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid limit parameter", e.getMessage());
                }
        }


        @Test
        void parseInvalidUpdatedAfter() {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("updated_after=abc");

                try {
                        ExtendedSubordinateListingRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid updated_after parameter", e.getMessage());
                }
        }


        @Test
        void parseInvalidUpdatedBefore() {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
                httpRequest.appendQueryString("updated_before=abc");

                try {
                        ExtendedSubordinateListingRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid updated_before parameter", e.getMessage());
                }
        }


        @Test
        void rejectClaimWithComma() {

                try {
                        new ExtendedSubordinateListingRequest.Builder(ENDPOINT)
                                .claims(Arrays.asList("subordinate_statement", "trust,marks"));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The claim name must not contain a comma", e.getMessage());
                }
        }
}
