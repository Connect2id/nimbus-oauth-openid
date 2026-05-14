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
 * Subordinate listing response.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.2.2.
 * </ul>
 */
public abstract class SubordinateListingResponse implements Response {
	
	
	/**
	 * Casts this response to a subordinate listing success response.
	 *
	 * @return The subordinate listing success response.
	 */
	public SubordinateListingSuccessResponse toSuccessResponse() {
		return (SubordinateListingSuccessResponse)this;
	}
	
	
	/**
	 * Casts this response to a subordinate listing error response.
	 *
	 * @return The subordinate listing error response.
	 */
	public SubordinateListingErrorResponse toErrorResponse() {
		return (SubordinateListingErrorResponse)this;
	}
	
	
	/**
	 * Parses a subordinate listing response from the specified HTTP response.
	 *
	 * @param httpResponse The HTTP response. Must not be {@code null}.
	 *
	 * @return The subordinate listing response.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static SubordinateListingResponse parse(final HTTPResponse httpResponse)
		throws ParseException {

		if (httpResponse.indicatesSuccess()) {
			return SubordinateListingSuccessResponse.parse(httpResponse);
		} else {
			return SubordinateListingErrorResponse.parse(httpResponse);
		}
	}
}
