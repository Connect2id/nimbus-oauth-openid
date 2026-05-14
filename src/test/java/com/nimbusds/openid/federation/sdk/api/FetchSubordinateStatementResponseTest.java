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


import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;


public class FetchSubordinateStatementResponseTest {


        @Test
        public void testParseSuccess() throws Exception {
		
		SubordinateStatement ss = FetchSubordinateStatementSuccessResponseTest.createSignedSubordinateStatement();
		FetchSubordinateStatementSuccessResponse response = new FetchSubordinateStatementSuccessResponse(ss);
		HTTPResponse httpResponse = response.toHTTPResponse();
		
		response = FetchSubordinateStatementResponse.parse(httpResponse).toSuccessResponse();
		assertEquals(ss.getSignedJWT().serialize(), response.getSubordinateStatement().getSignedJWT().serialize());
	}


        @Test
        public void testParseError() throws Exception {
		
		FederationAPIError error = new FederationAPIError(
			"invalid_request",
			"Missing required iss (issuer) request parameter")
			.withStatusCode(400);
		
		FetchSubordinateStatementErrorResponse response = new FetchSubordinateStatementErrorResponse(error);
		HTTPResponse httpResponse = response.toHTTPResponse();
		
		response = FetchSubordinateStatementResponse.parse(httpResponse).toErrorResponse();
		assertEquals(error.toJSONObject(), response.getErrorObject().toJSONObject());
		assertFalse(response.indicatesSuccess());
	}
}
