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
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import junit.framework.TestCase;

import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.util.Collections;
import java.util.List;
import java.util.Map;


public class FetchSubordinateStatementRequestTest extends TestCase {

	private static final URI ENDPOINT = URI.create("https://openid.sunet.se/federation_api_endpoint");

	private static final Issuer ISSUER = new Issuer("https://openid.sunet.se");

	private static final Subject SUBJECT = new Subject("https://https://ntnu.andreas.labs.uninett.no/");


	public void testConstructor_withSubject() throws Exception {
		FetchSubordinateStatementRequest request = new FetchSubordinateStatementRequest(ENDPOINT, SUBJECT);
		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(SUBJECT, request.getSubject());
		assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
		
		HTTPRequest httpRequest = request.toHTTPRequest();
		assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
		assertTrue(httpRequest.getURI().toString().startsWith(ENDPOINT.toString()));
		Map<String, List<String>> params = httpRequest.getQueryStringParameters();
		assertEquals(Collections.singletonList(SUBJECT.getValue()), params.get("sub"));
		assertEquals(1, params.size());

		request = FetchSubordinateStatementRequest.parse(httpRequest);
		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(SUBJECT, request.getSubject());
		assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
	}
	
	
	public void testConstructor_withSubjectEntityID() throws Exception {
		
		FetchSubordinateStatementRequest request = new FetchSubordinateStatementRequest(ENDPOINT, new EntityID(SUBJECT));
		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(SUBJECT, request.getSubject());
		assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());

		HTTPRequest httpRequest = request.toHTTPRequest();
		assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
		assertTrue(httpRequest.getURI().toString().startsWith(ENDPOINT.toString()));
		Map<String, List<String>> params = httpRequest.getQueryStringParameters();
		assertEquals(Collections.singletonList(SUBJECT.getValue()), params.get("sub"));
		assertEquals(1, params.size());

		request = FetchSubordinateStatementRequest.parse(httpRequest);
		assertEquals(ENDPOINT, request.getEndpointURI());
		assertEquals(SUBJECT, request.getSubject());
		assertEquals(new EntityID(SUBJECT), request.getSubjectEntityID());
	}
	
	
	public void testParse_notGET() throws MalformedURLException {
		
		try {
			FetchSubordinateStatementRequest.parse(new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/federation")));
			fail();
		} catch (ParseException  e) {
			assertEquals("The HTTP request method must be GET", e.getMessage());
		}
	}
}
