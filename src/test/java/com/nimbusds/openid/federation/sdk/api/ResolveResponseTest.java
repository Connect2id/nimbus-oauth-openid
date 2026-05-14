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
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.ResolveStatement;
import org.junit.Test;

import static org.junit.Assert.*;


public class ResolveResponseTest {


        @Test
        public void testParseSuccess() throws ParseException {
		
		ResolveStatement statement = ResolveSuccessResponseTest.createSampleResolveStatement();
		ResolveSuccessResponse response = new ResolveSuccessResponse(statement);
		HTTPResponse httpResponse = response.toHTTPResponse();
		
		response = ResolveResponse.parse(httpResponse).toSuccessResponse();
		assertEquals(statement.getSignedJWT().serialize(), response.getResolveStatement().getSignedJWT().serialize());
		assertTrue(response.indicatesSuccess());
	}


        @Test
        public void testParseError() throws ParseException {
		
		FederationAPIError error = new FederationAPIError(
			"invalid_request",
			"Missing required iss (issuer) request parameter")
			.withStatusCode(400);
		
		ResolveErrorResponse response = new ResolveErrorResponse(error);
		HTTPResponse httpResponse = response.toHTTPResponse();
		
		response = ResolveErrorResponse.parse(httpResponse).toErrorResponse();
		assertEquals(error.toJSONObject(), response.getErrorObject().toJSONObject());
		assertFalse(response.indicatesSuccess());
	}


        @Test( expected = NullPointerException.class)
        public void testParseNullHTTPResponse() throws ParseException {

		ResolveResponse.parse(null);
	}


        @Test(expected = ClassCastException.class)
        public void testSuccessResponseToErrorResponse() {

		ResolveStatement statement = ResolveSuccessResponseTest.createSampleResolveStatement();
		ResolveSuccessResponse response = new ResolveSuccessResponse(statement);
		response.toErrorResponse();
	}


        @Test(expected = ClassCastException.class)
        public void testErrorResponseToSuccessResponse() {

		FederationAPIError error = new FederationAPIError(
			"invalid_request",
			"Missing required iss (issuer) request parameter")
			.withStatusCode(400);
		ResolveErrorResponse response = new ResolveErrorResponse(error);
		response.toSuccessResponse();
	}


        @Test
        public void testParseErrorWithDifferentStatusCode() throws ParseException {

		FederationAPIError error = new FederationAPIError(
			"server_error",
			"Internal server error")
			.withStatusCode(500);

		ResolveErrorResponse response = new ResolveErrorResponse(error);
		HTTPResponse httpResponse = response.toHTTPResponse();

		response = ResolveResponse.parse(httpResponse).toErrorResponse();
		assertEquals("server_error", response.getErrorObject().getCode());
		assertEquals("Internal server error", response.getErrorObject().getDescription());
		assertEquals(500, response.getErrorObject().getHTTPStatusCode());
		assertFalse(response.indicatesSuccess());
	}


        @Test
        public void testParseInvalidContentType() {

		HTTPResponse httpResponse = new HTTPResponse(200);
		httpResponse.setEntityContentType(ContentType.APPLICATION_JWT);
		httpResponse.setBody(ResolveSuccessResponseTest.createSampleResolveStatement().getSignedJWT().serialize());

		try {
			ResolveResponse.parse(httpResponse);
			fail();
		} catch (ParseException e) {
			assertEquals("The HTTP Content-Type header must be application/resolve-response+jwt, received application/jwt", e.getMessage());
		}
	}


        @Test
        public void testParseInvalidJWTResponse() {

		HTTPResponse httpResponse = new HTTPResponse(200);
		httpResponse.setEntityContentType(ResolveStatement.CONTENT_TYPE);
		httpResponse.setBody("--invalid--jwt--");

		try {
			ResolveResponse.parse(httpResponse);
			fail();
		} catch (ParseException e) {
			assertEquals("Invalid JWT serialization: Missing dot delimiter(s)", e.getMessage());
		}
	}
}
