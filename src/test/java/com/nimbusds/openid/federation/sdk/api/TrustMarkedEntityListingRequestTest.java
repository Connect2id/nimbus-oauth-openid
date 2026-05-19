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
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.Test;

import java.net.URI;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;


public class TrustMarkedEntityListingRequestTest {


	private static final URI ENDPOINT = URI.create("https://openid.sunet.se/trust_marks/list");

	private static final TrustMarkType TRUST_MARK_TYPE = new TrustMarkType("tm-1");
	
	private static final Subject SUB = new Subject("https://rp.example.com");


        @Test
        public void testLifecycle() throws Exception {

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
        public void testLifecycle_withSubject() throws Exception {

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
	public void testConstructor_nullEndpoint() {

		TrustMarkedEntityListingRequest request = new TrustMarkedEntityListingRequest(null, TRUST_MARK_TYPE, SUB);
		assertNull(request.getEndpointURI());
		assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
		assertEquals(SUB, request.getSubject());

		Map<String, List<String>> params = request.toParameters();
		assertEquals(Collections.singletonList(TRUST_MARK_TYPE.getValue()), params.get("trust_mark_type"));
		assertEquals(Collections.singletonList(SUB.getValue()), params.get("sub"));
		assertEquals(2, params.size());
	}


        @Test(expected = NullPointerException.class)
        public void testConstructor_nullTrustMarkID() {

		new TrustMarkedEntityListingRequest(
			ENDPOINT,
			null,
			SUB);
	}


        @Test
        public void testParse_unsupportedMethod() {
		
		try {
			TrustMarkedEntityListingRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
			fail();
		} catch (ParseException e) {
			assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
		}
	}


        @Test
        public void testParse_MissingTrustMarkType() {

		try {
			TrustMarkedEntityListingRequest.parse(new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT));
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid trust_mark_type: The value must not be null or blank", e.getMessage());
		}
	}


	@Test
	public void testParse_EmptyTrustMarkType() {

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
	public void testParse_BlankTrustMarkType() {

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
	public void testParse_EmptySubject() throws Exception {

		HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, ENDPOINT);
		httpRequest.appendQueryString("trust_mark_type=" + TRUST_MARK_TYPE.getValue() + "&sub=");

		TrustMarkedEntityListingRequest request = TrustMarkedEntityListingRequest.parse(httpRequest);

		assertEquals(TRUST_MARK_TYPE, request.getTrustMarkType());
		assertNull(request.getSubject());
	}


	@Test
	public void testToHTTPRequest_verifyURIConstruction() {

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
