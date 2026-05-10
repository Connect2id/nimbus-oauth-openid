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
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.oauth2.sdk.util.URIUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Fetch subordinate statement request.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.1.
 * </ul>
 */
@Immutable
public class FetchSubordinateStatementRequest extends FederationAPIRequest {
	
	
	/**
	 * The subject.
	 */
	private final Subject subject;
	
	
	/**
         * Creates a new fetch subordinate statement request.
         *
         * @param endpoint The fetch endpoint. Must not be {@code null}.
         * @param subject  The subject entity identifier. Must not be
	 *                 {@code null}.
         */
	public FetchSubordinateStatementRequest(final URI endpoint, final Subject subject) {
		super(endpoint);
		this.subject = Objects.requireNonNull(subject);
	}
	
	
	/**
	 * Creates a new fetch entity statement request.
	 *
	 * @param endpoint The fetch endpoint. Must not be {@code null}.
	 * @param subject  The subject entity identifier. Must not be
	 *                 {@code null}.
	 */
	public FetchSubordinateStatementRequest(final URI endpoint, final EntityID subject) {
		this(endpoint, new Subject(subject.getValue()));
	}
	
	
	/**
	 * Returns the subject.
	 *
	 * @return The subject.
	 */
	public Subject getSubject() {
		return subject;
	}
	
	
	/**
	 * Returns the subject entity ID.
	 *
	 * @return The subject entity ID.
	 */
	public EntityID getSubjectEntityID() {
		return new EntityID(getSubject().getValue());
	}
	
	
	@Override
	public Map<String, List<String>> toParameters() {
		
		Map<String, List<String>> params = new HashMap<>();
		params.put("sub", Collections.singletonList(getSubject().getValue()));
		return params;
	}


	@Override
	protected boolean requiresPOST() {
		return false;
	}


	/**
	 * Parses a fetch subordinate statement request from the specified
	 * query string parameters.
	 *
	 * @param params The query string parameters. Must not be {@code null}.
	 *
	 * @return The fetch subordinate statement request.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static FetchSubordinateStatementRequest parse(final Map<String, List<String>> params)
		throws ParseException {
		
		String subjectValue = MultivaluedMapUtils.getFirstValue(params, "sub");
		if (StringUtils.isBlank(subjectValue)) {
			throw new ParseException("Missing or invalid sub");
		}
		return new FetchSubordinateStatementRequest(null, new Subject(subjectValue));
	}
	
	
	/**
	 * Parses a fetch subordinate statement request from the specified HTTP
	 * request.
	 *
	 * @param httpRequest The HTTP request. Must not be {@code null}.
	 *
	 * @return The fetch subordinate statement request.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static FetchSubordinateStatementRequest parse(final HTTPRequest httpRequest)
		throws ParseException {
		
		httpRequest.ensureMethod(HTTPRequest.Method.GET);
		FetchSubordinateStatementRequest request = parse(httpRequest.getQueryStringParameters());
		return new FetchSubordinateStatementRequest(
			URIUtils.getBaseURI(httpRequest.getURI()),
                        request.getSubject());
	}
}
