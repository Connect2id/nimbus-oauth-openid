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
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.oauth2.sdk.util.URIUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Subordinate listing request.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.2.1.
 * </ul>
 */
@Immutable
public class SubordinateListingRequest extends FederationAPIRequest {
	
	
	/**
	 * Optional filter of the entity types.
	 */
	private final Set<EntityType> entityTypes;


	/**
	 * {@code true} to include only entities with valid trust marks.
	 */
	private final boolean trustMarked;


	/**
	 * Optional filter of the trust mark type.
	 */
	private final TrustMarkType trustMarkType;


	/**
	 * {@code true} to include only intermediate entities.
	 */
	private final boolean intermediate;
	
	
	/**
	 * Creates a new subordinate listing request.
	 *
	 * @param endpoint The subordinate list endpoint. Must not be
	 *                 {@code null}.
	 */
	public SubordinateListingRequest(final URI endpoint) {
		this(endpoint, null, false, null, false);
	}
	
	
	/**
	 * Creates a new subordinate listing request.
	 *
	 * @param endpoint      The subordinate list endpoint. Must not be
	 *                      {@code null}.
	 * @param entityTypes   The entity types to include in the listing,
	 *                      empty set or {@code null} for any.
	 * @param trustMarked   {@code true} to include only entities with
	 *                      valid trust marks.
	 * @param trustMarkType Optional trust mark type to filter the
	 *                      entities, {@code null} if none.
	 * @param intermediate  {@code true} to include only intermediate
	 *                      entities.
	 */
	public SubordinateListingRequest(final URI endpoint,
					 final Set<EntityType> entityTypes,
					 final boolean trustMarked,
					 final TrustMarkType trustMarkType,
					 final boolean intermediate) {
		super(endpoint);
		this.entityTypes = entityTypes != null ?
			Collections.unmodifiableSet(entityTypes) :
			Collections.<EntityType>emptySet();
		this.trustMarked = trustMarked;
		this.trustMarkType = trustMarkType;
		this.intermediate = intermediate;
	}
	
	
	/**
	 * Returns the entity types to include in the listing.
	 *
	 * @return The entity types, empty set for any.
	 */
	public Set<EntityType> getEntityTypes() {
		return entityTypes;
	}


	/**
	 * Returns {@code true} to include only entities with valid trust
	 * marks.
	 *
	 * @return {@code true} to include only entities with valid trust
	 *         marks.
	 */
	public boolean trustMarkedOnly() {
		return trustMarked;
	}


	/**
	 * Returns the trust mark type to filter the entities.
	 *
	 * @return The trust mark type, {@code null} if none.
	 */
	public TrustMarkType getTrustMarkType() {
		return trustMarkType;
	}


	/**
	 * Returns {@code true} to include only intermediate entities.
	 *
	 * @return {@code true} to include only intermediate entities.
	 */
	public boolean intermediateEntitiesOnly() {
		return intermediate;
	}


	@Override
	public Map<String, List<String>> toParameters() {
		Map<String, List<String>> params = new HashMap<>();
		if (CollectionUtils.isNotEmpty(getEntityTypes())) {
			params.put("entity_type", Identifier.toStringList(getEntityTypes()));
		}
		if (trustMarkedOnly()) {
			params.put("trust_marked", Collections.singletonList(trustMarkedOnly() + ""));
		}
		if (getTrustMarkType() != null) {
			params.put("trust_mark_type", Collections.singletonList(getTrustMarkType().getValue()));
		}
		if (intermediateEntitiesOnly()) {
			params.put("intermediate", Collections.singletonList(intermediateEntitiesOnly() + ""));
		}
		return Collections.unmodifiableMap(params);
	}


	@Override
	protected boolean requiresPOST() {
		return false;
	}


	/**
	 * Parses an entity listing request from the specified HTTP request.
	 *
	 * @param httpRequest The HTTP request. Must not be {@code null}.
	 *
	 * @return The entity listing request.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static SubordinateListingRequest parse(final HTTPRequest httpRequest)
		throws ParseException {
		
		httpRequest.ensureMethod(HTTPRequest.Method.GET);
		
		Set<EntityType> entityTypes = null;
		Map<String, List<String>> params = httpRequest.getQueryStringParameters();
		List<String> values = params.get("entity_type");
		if (CollectionUtils.isNotEmpty(values)) {
			entityTypes = new HashSet<>();
			for (String v: values) {
				if (StringUtils.isNotBlank(v)) {
					entityTypes.add(EntityType.parse(v));
				}
			}
		}

		boolean trustMarked = "true".equals(MultivaluedMapUtils.getFirstValue(params, "trust_marked"));

		TrustMarkType trustMarkType = TrustMarkType.parseOptional(MultivaluedMapUtils.getFirstValue(params, "trust_mark_type"));

		boolean intermediate = "true".equals(MultivaluedMapUtils.getFirstValue(params, "intermediate"));

		return new SubordinateListingRequest(
			URIUtils.getBaseURI(httpRequest.getURI()),
			entityTypes,
			trustMarked,
			trustMarkType,
			intermediate);
	}
}
