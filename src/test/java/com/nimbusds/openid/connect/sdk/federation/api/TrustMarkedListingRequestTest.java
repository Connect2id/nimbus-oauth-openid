/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2020, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.api;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import junit.framework.TestCase;

import java.net.URI;
import java.util.*;


public class TrustMarkedListingRequestTest extends TestCase {


	private static final URI ENDPOINT = URI.create("https://openid.sunet.se/trust_marks/list");

	private static final Identifier TRUST_MARK_ID = new Identifier("tm-1");
	
	private static final Subject SUB = new Subject("https://rp.example.com");
	
	
	public void testLifecycle() throws Exception {

		TrustMarkedListingRequest request = new TrustMarkedListingRequest(
			ENDPOINT,
			TRUST_MARK_ID,
			null);
		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(TRUST_MARK_ID, request.getTrustMarkID());
		assertNull(request.getSubject());

		Map<String, List<String>> params = request.toParameters();
		assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_id"));
		assertEquals(1, params.size());
		
		HTTPRequest httpRequest = request.toHTTPRequest();
		assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
		params = httpRequest.getQueryStringParameters();
		assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_id"));
		assertEquals(1, params.size());

		request = TrustMarkedListingRequest.parse(httpRequest);

		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(TRUST_MARK_ID, request.getTrustMarkID());
		assertNull(request.getSubject());
	}


	public void testLifecycle_withSubject() throws Exception {

		TrustMarkedListingRequest request = new TrustMarkedListingRequest(
			ENDPOINT,
			TRUST_MARK_ID,
			SUB);
		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(TRUST_MARK_ID, request.getTrustMarkID());
		assertEquals(SUB, request.getSubject());

		Map<String, List<String>> params = request.toParameters();
		assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_id"));
		assertEquals(Collections.singletonList(SUB.getValue()), params.get("sub"));
		assertEquals(2, params.size());

		HTTPRequest httpRequest = request.toHTTPRequest();
		assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
		params = httpRequest.getQueryStringParameters();
		assertEquals(Collections.singletonList(TRUST_MARK_ID.getValue()), params.get("trust_mark_id"));
		assertEquals(Collections.singletonList(SUB.getValue()), params.get("sub"));
		assertEquals(2, params.size());

		request = TrustMarkedListingRequest.parse(httpRequest);

		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(TRUST_MARK_ID, request.getTrustMarkID());
		assertEquals(SUB, request.getSubject());
	}


	public void testConstructor_nullTrustMarkID() {

		try {
			new TrustMarkedListingRequest(
				ENDPOINT,
				null,
				SUB);
			fail();
		} catch (NullPointerException e) {
			assertNull(e.getMessage());
		}
	}
	
	
	public void testParse_unsupportedMethod() {
		
		try {
			TrustMarkedListingRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
			fail();
		} catch (ParseException e) {
			assertEquals("The HTTP request method must be GET", e.getMessage());
		}
	}


	public void testParse_MissingTrustMarkID() {

		try {
			TrustMarkedListingRequest.parse(new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT));
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid trust_mark_id: The value must not be null or blank", e.getMessage());
		}
	}
}
