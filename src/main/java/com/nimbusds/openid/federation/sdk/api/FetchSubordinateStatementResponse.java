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
import com.nimbusds.oauth2.sdk.Response;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;


/**
 * Fetch subordinate statement response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.1.2.
 * </ul>
 */
public abstract class FetchSubordinateStatementResponse implements Response {
	
	
	/**
	 * Casts this response to a fetch subordinate statement success
	 * response.
	 *
	 * @return The fetch subordinate statement success response.
	 */
	public FetchSubordinateStatementSuccessResponse toSuccessResponse() {
		return (FetchSubordinateStatementSuccessResponse)this;
	}
	
	
	/**
	 * Casts this response to a fetch subordinate statement error response.
	 *
	 * @return The fetch subordinate statement error response.
	 */
	public FetchSubordinateStatementErrorResponse toErrorResponse() {
		return (FetchSubordinateStatementErrorResponse)this;
	}
	
	
	/**
	 * Parses a fetch subordinate statement response from the specified HTTP
	 * response.
	 *
	 * @param httpResponse The HTTP response. Must not be {@code null}.
	 *
	 * @return The fetch subordinate statement response.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static FetchSubordinateStatementResponse parse(final HTTPResponse httpResponse)
		throws ParseException {
		if (httpResponse.indicatesSuccess()) {
			return FetchSubordinateStatementSuccessResponse.parse(httpResponse);
		} else {
			return FetchSubordinateStatementErrorResponse.parse(httpResponse);
		}
	}
}
