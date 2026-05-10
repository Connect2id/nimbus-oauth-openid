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
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.EntityStatement;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Fetch subordinate statement success response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.1.2.
 * </ul>
 */
@Immutable
public class FetchSubordinateStatementSuccessResponse extends FetchSubordinateStatementResponse {
	
	
	/**
	 * The subordinate statement.
	 */
	private final SubordinateStatement subordinateStatement;
	
	
	/**
	 * Creates a new fetch subordinate statement success response.
	 *
	 * @param subordinateStatement The subordinate statement. Must not be
	 *                             {@code null}.
	 */
	public FetchSubordinateStatementSuccessResponse(final SubordinateStatement subordinateStatement) {
		this.subordinateStatement = Objects.requireNonNull(subordinateStatement);
	}
	
	
	/**
	 * Returns the subordinate statement. Signature or expiration
	 * validation is not performed.
	 *
	 * @return The subordinate statement.
	 */
	public SubordinateStatement getSubordinateStatement() {
		
		return subordinateStatement;
	}
	
	
	@Override
	public boolean indicatesSuccess() {
		return true;
	}
	
	
	@Override
	public HTTPResponse toHTTPResponse() {

		HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
		httpResponse.setEntityContentType(EntityStatement.CONTENT_TYPE);
		httpResponse.setBody(getSubordinateStatement().getSignedJWT().serialize());
		return httpResponse;
	}
	
	
	/**
	 * Parses a fetch subordinate statement success response from the
	 * specified HTTP response.
	 *
	 * @param httpResponse The HTTP response. Must not be {@code null}.
	 *
	 * @return The fetch subordinate statement success response.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static FetchSubordinateStatementSuccessResponse parse(final HTTPResponse httpResponse)
		throws ParseException {
		
		httpResponse.ensureStatusCode(HTTPResponse.SC_OK);
		httpResponse.ensureEntityContentType(EntityStatement.CONTENT_TYPE);
		return new FetchSubordinateStatementSuccessResponse(
			SubordinateStatement.parse(httpResponse.getBodyAsSignedJWT())
		);
	}
}
