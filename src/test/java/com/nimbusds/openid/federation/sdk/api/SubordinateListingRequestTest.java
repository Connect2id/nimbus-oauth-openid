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


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.openid.federation.sdk.api.SubordinateListingRequest;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkID;
import junit.framework.TestCase;

import java.net.URI;
import java.util.*;


public class SubordinateListingRequestTest extends TestCase {


	private static final URI ENDPOINT = URI.create("https://openid.sunet.se/federation_api_endpoint");

	private static final TrustMarkID TRUST_MARK_ID = new TrustMarkID("tm-1");
	
	
	public void testLifecycle()
		throws ParseException {
		
		SubordinateListingRequest request = new SubordinateListingRequest(ENDPOINT);
		assertEquals(ENDPOINT, request.getEndpointURI());
		assertTrue(request.getEntityTypes().isEmpty());
		assertFalse(request.trustMarkedOnly());
		assertNull(request.getTrustMarkID());
		assertFalse(request.intermediateEntitiesOnly());

		assertTrue(request.toParameters().isEmpty());
		
		HTTPRequest httpRequest = request.toHTTPRequest();
		assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
		assertTrue(httpRequest.getQueryStringParameters().isEmpty());

		request = SubordinateListingRequest.parse(httpRequest);

		assertEquals(ENDPOINT, request.getEndpointURI());
		assertTrue(request.getEntityTypes().isEmpty());
		assertFalse(request.trustMarkedOnly());
		assertNull(request.getTrustMarkID());
		assertFalse(request.intermediateEntitiesOnly());
	}
	
	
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
		assertNull(request.getTrustMarkID());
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
		assertNull(request.getTrustMarkID());
		assertFalse(request.intermediateEntitiesOnly());
	}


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
		assertEquals(TRUST_MARK_ID, request.getTrustMarkID());
		assertFalse(request.intermediateEntitiesOnly());

		Map<String, List<String>> params = request.toParameters();
		assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
		assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
		assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_id"));
		assertEquals(3, params.size());

		HTTPRequest httpRequest = request.toHTTPRequest();
		assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
		params = httpRequest.getQueryStringParameters();
		assertEquals(Identifier.toStringList(entityTypes), params.get("entity_type"));
		assertEquals(Collections.singletonList("true"), params.get("trust_marked"));
		assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_id"));
		assertEquals(3, params.size());

		request = SubordinateListingRequest.parse(httpRequest);

		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(entityTypes, request.getEntityTypes());
		assertTrue(request.trustMarkedOnly());
		assertEquals(TRUST_MARK_ID, request.getTrustMarkID());
		assertFalse(request.intermediateEntitiesOnly());
	}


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
		assertNull(request.getTrustMarkID());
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
		assertNull(request.getTrustMarkID());
		assertTrue(request.intermediateEntitiesOnly());
	}
	
	
	public void testParse_unsupportedMethod() {
		
		try {
			SubordinateListingRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
			fail();
		} catch (ParseException e) {
			assertEquals("The HTTP request method must be GET", e.getMessage());
		}
	}
}
