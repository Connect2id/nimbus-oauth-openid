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
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkID;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Trust mark request.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public class TrustMarkRequest extends FederationAPIRequest {


	/**
	 * The trust mark ID.
	 */
	private final TrustMarkID trustMarkID;


	/**
	 * The trust mark subject.
	 */
	private final Subject subject;


	/**
	 * Creates a new trust mark request.
	 *
	 * @param endpoint    The trust mark endpoint. Must not be
	 *                    {@code null}.
	 * @param trustMarkID The trust mark ID. Must not be {@code null}.
	 * @param sub         The trust mark subject. Must not be {@code null}.
	 */
	public TrustMarkRequest(final URI endpoint,
				final TrustMarkID trustMarkID,
				final Subject sub) {

		super(endpoint);
		this.trustMarkID = Objects.requireNonNull(trustMarkID);
		this.subject = Objects.requireNonNull(sub);
	}


	/**
	 * Returns the trust mark ID.
	 *
	 * @return The trust mark ID.
	 */
	public TrustMarkID getTrustMarkID() {
		return trustMarkID;
	}
	
	
	/**
	 * Returns the trust mark subject.
	 *
	 * @return The trust mark subject.
	 */
	public Subject getSubject() {
		return subject;
	}
	
	
	/**
	 * Returns the trust mark subject entity ID.
	 *
	 * @return The trust mark subject entity ID.
	 */
	public EntityID getSubjectEntityID() {
		return new EntityID(subject);
	}
	
	
	@Override
	public Map<String, List<String>> toParameters() {
		Map<String, List<String>> params = new LinkedHashMap<>();
		params.put("trust_mark_id", Collections.singletonList(getTrustMarkID().getValue()));
		params.put("sub", Collections.singletonList(getSubject().getValue()));
		return params;
	}


	@Override
	protected boolean requiresPOST() {
		return true;
	}
	
	
	/**
	 * Parses a trust mark request from the specified request parameters.
	 *
	 * @param params The request parameters. Must not be {@code null}.
	 *
	 * @return The trust mark request.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static TrustMarkRequest parse(final Map<String, List<String>> params)
		throws ParseException {

		String value = MultivaluedMapUtils.getFirstValue(params, "trust_mark_id");
		if (StringUtils.isBlank(value)) {
			throw new ParseException("Missing or invalid trust_mark_id");
		}
		TrustMarkID trustMarkID = new TrustMarkID(value);

		value = MultivaluedMapUtils.getFirstValue(params, "sub");
		if (StringUtils.isBlank(value)) {
			throw new ParseException("Missing or invalid sub");
		}
		Subject subject = new Subject(value);

		try {
			return new TrustMarkRequest(null, trustMarkID, subject);
		} catch (NullPointerException e) {
			throw new ParseException("Invalid request");
		}
	}
	
	
	/**
	 * Parses a trust mark request from the specified HTTP request.
	 *
	 * @param httpRequest The HTTP request. Must not be {@code null}.
	 *
	 * @return The trust mark request.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static TrustMarkRequest parse(final HTTPRequest httpRequest)
		throws ParseException {
		
		httpRequest.ensureMethod(HTTPRequest.Method.GET);
		TrustMarkRequest request = TrustMarkRequest.parse(httpRequest.getQueryStringParameters());
		return new TrustMarkRequest(httpRequest.getURI(), request.getTrustMarkID(), request.getSubject());
	}
}
