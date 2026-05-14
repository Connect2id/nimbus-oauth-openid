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


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.Test;

import java.net.URI;
import java.util.*;

import static org.junit.Assert.*;


public class SubordinateListingRequestTest {


	private static final URI ENDPOINT = URI.create("https://openid.sunet.se/federation_api_endpoint");

	private static final TrustMarkType TRUST_MARK_ID = new TrustMarkType("tm-1");


        @Test
        public void testLifecycle()
		throws ParseException {
		
		SubordinateListingRequest request = new SubordinateListingRequest(ENDPOINT);
		assertEquals(ENDPOINT, request.getEndpointURI());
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
		assertTrue(request.getEntityTypes().isEmpty());
		assertFalse(request.trustMarkedOnly());
		assertNull(request.getTrustMarkType());
		assertFalse(request.intermediateEntitiesOnly());
	}


        @Test
        public void testLifecycle_withEntityType() throws Exception {
		
		EntityType entityType = EntityType.OPENID_PROVIDER;
		SubordinateListingRequest request = new SubordinateListingRequest(
			ENDPOINT,
			Collections.singleton(entityType),
			false,
			null,
			false);
		assertEquals(ENDPOINT, request.getEndpointURI());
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
		assertEquals(Collections.singleton(entityType), request.getEntityTypes());
		assertFalse(request.trustMarkedOnly());
		assertNull(request.getTrustMarkType());
		assertFalse(request.intermediateEntitiesOnly());
	}


        @Test
        public void testLifecycle_withTrustMarkParams() throws Exception {

		Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));
		SubordinateListingRequest request = new SubordinateListingRequest(
			ENDPOINT,
			entityTypes,
			true,
			TRUST_MARK_ID,
			false);
		assertEquals(ENDPOINT, request.getEndpointURI());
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
		assertEquals(entityTypes, request.getEntityTypes());
		assertTrue(request.trustMarkedOnly());
		assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
		assertFalse(request.intermediateEntitiesOnly());
	}


        @Test
        public void testLifecycle_withIntermediateParam() throws Exception {

		SubordinateListingRequest request = new SubordinateListingRequest(
			ENDPOINT,
			null,
			false,
			null,
			true);
		assertEquals(ENDPOINT, request.getEndpointURI());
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
		assertTrue(request.getEntityTypes().isEmpty());
		assertFalse(request.trustMarkedOnly());
		assertNull(request.getTrustMarkType());
		assertTrue(request.intermediateEntitiesOnly());
	}


	@Test
	public void testLifecycle_withMultipleEntityTypes() throws Exception {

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
		assertEquals(entityTypes, request.getEntityTypes());
		assertFalse(request.trustMarkedOnly());
		assertNull(request.getTrustMarkType());
		assertFalse(request.intermediateEntitiesOnly());
	}


	@Test
	public void testLifecycle_withAllParameters() throws Exception {

		Set<EntityType> entityTypes = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));
		SubordinateListingRequest request = new SubordinateListingRequest(
			ENDPOINT,
			entityTypes,
			true,
			TRUST_MARK_ID,
			true);
		assertEquals(ENDPOINT, request.getEndpointURI());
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
		assertEquals(entityTypes, request.getEntityTypes());
		assertTrue(request.trustMarkedOnly());
		assertEquals(TRUST_MARK_ID, request.getTrustMarkType());
		assertTrue(request.intermediateEntitiesOnly());
	}


        @Test
        public void testParse_unsupportedMethod() {
		
		try {
			SubordinateListingRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
			fail();
		} catch (ParseException e) {
			assertEquals("The HTTP request method must be GET", e.getMessage());
		}
	}


	@Test
	public void testParse_withTrustMarkedFalse() throws Exception {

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
	public void testParse_withIntermediateFalse() throws Exception {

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
	public void testParse_withEmptyEntityTypeValues() throws Exception {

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
	public void testToHTTPRequest_withAllParameters() throws Exception {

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
