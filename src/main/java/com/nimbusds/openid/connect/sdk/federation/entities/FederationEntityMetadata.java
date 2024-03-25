/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.entities;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;


/**
 * Federation entity metadata.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class FederationEntityMetadata {


	/**
	 * The registered parameter names.
	 */
	private static final Set<String> REGISTERED_PARAMETER_NAMES;


	static {
		Set<String> p = new HashSet<>();

		p.add("federation_fetch_endpoint");
		p.add("federation_resolve_endpoint");
		p.add("federation_list_endpoint");
		p.add("federation_trust_mark_status_endpoint");
		p.add("federation_trust_mark_list_endpoint");
		p.add("federation_trust_mark_endpoint");
		p.add("federation_historical_keys_endpoint");

		// common parameters
		p.add("organization_name");
		p.add("contacts");
		p.add("logo_uri");
		p.add("policy_uri");
		p.add("homepage_uri");

		REGISTERED_PARAMETER_NAMES = Collections.unmodifiableSet(p);
	}


	/**
	 * Gets the registered (standard) federation entity metadata parameter
	 * names.
	 *
	 * @return The registered parameter names, as an unmodifiable set.
	 */
	public static Set<String> getRegisteredParameterNames() {

		return REGISTERED_PARAMETER_NAMES;
	}
	
	
	/**
	 * The federation fetch endpoint.
	 */
	private URI federationFetchEndpoint;


	/**
	 * The federation resolve endpoint.
	 */
	private URI federationResolveEndpoint;
	
	
	/**
	 * The federation list endpoint.
	 */
	private URI federationListEndpoint;


	/**
	 * The federation trust mark status endpoint.
	 */
	private URI federationTrustMarkStatusEndpoint;


	/**
	 * The federation trust mark list endpoint.
	 */
	private URI federationTrustMarkListEndpoint;


	/**
	 * The federation trust mark endpoint.
	 */
	private URI federationTrustMarkEndpoint;


	/**
	 * The federation historical keys endpoint.
	 */
	private URI federationHistoricalKeysEndpoint;
	
	
	/**
	 * The organisation name.
	 */
	private String organizationName;
	
	
	/**
	 * The contacts.
	 */
	private List<String> contacts;
	
	
	/**
	 * The logo URI.
	 */
	private URI logoURI;
	
	
	/**
	 * The policy URI.
	 */
	private URI policyURI;
	
	
	/**
	 * The homepage URI.
	 */
	private URI homepageURI;


	/**
	 * The custom metadata fields.
	 */
	private JSONObject customFields;
	
	
	/**
	 * Creates a new federation entity metadata.
	 */
	public FederationEntityMetadata() {
		customFields = new JSONObject();
	}
	
	
	/**
	 * Gets the federation fetch endpoint. Corresponds to the
	 * {@code federation_fetch_endpoint} metadata field.
	 *
	 * @return The federation fetch endpoint, {@code null} if not
	 *         specified.
	 */
	public URI getFederationFetchEndpointURI() {
		return federationFetchEndpoint;
	}
	
	
	/**
	 * Sets the federation fetch endpoint. Corresponds to the
	 * {@code federation_fetch_endpoint} metadata field.
	 *
	 * @param federationFetchEndpoint The federation fetch endpoint,
	 *                                {@code null} if not specified.
	 */
	public void setFederationFetchEndpointURI(final URI federationFetchEndpoint) {
		this.federationFetchEndpoint = federationFetchEndpoint;
	}


	/**
	 * Gets the federation resolve endpoint. Corresponds to the
	 * {@code federation_resolve_endpoint} metadata field.
	 *
	 * @return The federation resolve endpoint, {@code null} if not
	 *         specified.
	 */
	public URI getFederationResolveEndpointURI() {
		return federationResolveEndpoint;
	}


	/**
	 * Sets the federation resolve endpoint. Corresponds to the
	 * {@code federation_resolve_endpoint} metadata field.
	 *
	 * @param federationResolveEndpoint The federation resolve endpoint,
	 *                                  {@code null} if not specified.
	 */
	public void setFederationResolveEndpointURI(final URI federationResolveEndpoint) {
		this.federationResolveEndpoint = federationResolveEndpoint;
	}
	
	
	/**
	 * Gets the federation list endpoint. Corresponds to the
	 * {@code federation_list_endpoint} metadata field.
	 *
	 * @return The federation list endpoint, {@code null} if not specified.
	 */
	public URI getFederationListEndpointURI() {
		return federationListEndpoint;
	}
	
	
	/**
	 * Sets the federation list endpoint. Corresponds to the
	 * {@code federation_list_endpoint} metadata field.
	 *
	 * @param federationListEndpoint The federation list endpoint,
	 *                               {@code null} if not specified.
	 */
	public void setFederationListEndpointURI(final URI federationListEndpoint) {
		this.federationListEndpoint = federationListEndpoint;
	}
	
	
	/**
	 * Gets the federation trust mark status endpoint. Corresponds to the
	 * {@code federation_trust_mark_status_endpoint} metadata field.
	 *
	 * @return The federation trust mark status endpoint, {@code null} if
	 *         not specified.
	 */
	public URI getFederationTrustMarkStatusEndpointURI() {
		return federationTrustMarkStatusEndpoint;
	}
	
	
	/**
	 * Sets the federation trust mark status endpoint. Corresponds to the
	 * {@code federation_trust_mark_status_endpoint} metadata field.
	 *
	 * @param federationTrustMarkStatusEndpoint The federation trust mark
	 *                                          status endpoint,
	 *                                          {@code null} if not
	 *                                          specified.
	 */
	public void setFederationTrustMarkStatusEndpointURI(final URI federationTrustMarkStatusEndpoint) {
		this.federationTrustMarkStatusEndpoint = federationTrustMarkStatusEndpoint;
	}


	/**
	 * Gets the federation trust mark list endpoint. Corresponds to the
	 * {@code federation_trust_mark_list_endpoint} metadata field.
	 *
	 * @return The federation trust mark list endpoint, {@code null} if not
	 *         specified.
	 */
	public URI getFederationTrustMarkListEndpointURI() {
		return federationTrustMarkListEndpoint;
	}


	/**
	 * Sets the federation trust mark list endpoint. Corresponds to the
	 * {@code federation_trust_mark_list_endpoint} metadata field.
	 *
	 * @param federationTrustMarkListEndpoint The federation trust mark
	 *                                        list endpoint, {@code null}
	 *                                        if not specified.
	 */
	public void setFederationTrustMarkListEndpointURI(final URI federationTrustMarkListEndpoint) {
		this.federationTrustMarkListEndpoint = federationTrustMarkListEndpoint;
	}


	/**
	 * Gets the federation trust mark endpoint. Corresponds to the
	 * {@code federation_trust_mark_endpoint} metadata field.
	 *
	 * @return The federation trust mark endpoint, {@code null} if not
	 *         specified.
	 */
	public URI getFederationTrustMarkEndpointURI() {
		return federationTrustMarkEndpoint;
	}


	/**
	 * Sets the federation trust mark endpoint. Corresponds to the
	 * {@code federation_trust_mark_endpoint} metadata field.
	 *
	 * @param federationTrustMarkEndpoint The federation trust mark list
	 *                                    endpoint, {@code null} if not
	 *                                    specified.
	 */
	public void setFederationTrustMarkEndpointURI(final URI federationTrustMarkEndpoint) {
		this.federationTrustMarkEndpoint = federationTrustMarkEndpoint;
	}


	/**
	 * Gets the federation historical keys endpoint. Corresponds to the
	 * {@code federation_historical_keys_endpoint} metadata field.
	 *
	 * @return The federation trust mark endpoint, {@code null} if not
	 *         specified.
	 */
	public URI getFederationHistoricalKeysEndpointURI() {
		return federationHistoricalKeysEndpoint;
	}


	/**
	 * Sets the federation historical keys endpoint. Corresponds to the
	 * {@code federation_historical_keys_endpoint} metadata field.
	 *
	 * @param federationHistoricalKeysEndpoint The federation historical
	 *                                         keys endpoint, {@code null}
	 *                                         if not specified.
	 */
	public void setFederationHistoricalKeysEndpointURI(final URI federationHistoricalKeysEndpoint) {
		this.federationHistoricalKeysEndpoint = federationHistoricalKeysEndpoint;
	}
	
	
	/**
	 * Gets the organisation name. Corresponds to the
	 * {@code organization_name} metadata field.
	 *
	 * @return The organisation name, {@code null} if not specified.
	 */
	public String getOrganizationName() {
		return organizationName;
	}
	
	
	/**
	 * Sets the organisation name. Corresponds to the
	 * {@code organization_name} metadata field.
	 *
	 * @param organizationName The organisation name, {@code null} if not
	 *                         specified.
	 */
	public void setOrganizationName(final String organizationName) {
		this.organizationName = organizationName;
	}
	
	
	/**
	 * Gets the entity contacts. Corresponds to the {@code contacts}
	 * metadata field.
	 *
	 * @return The contacts, such as names, e-mail addresses and phone
	 *         numbers, {@code null} if not specified.
	 */
	public List<String> getContacts() {
		return contacts;
	}
	
	
	/**
	 * Sets the entity contacts. Corresponds to the {@code contacts}
	 * metadata field.
	 *
	 * @param contacts The contacts, such as names, e-mail addresses and
	 *                 phone numbers, {@code null} if not specified.
	 */
	public void setContacts(final List<String> contacts) {
		this.contacts = contacts;
	}
	
	
	/**
	 * Gets the logo URI. Corresponds to the {@code logo_uri} metadata
	 * field.
	 *
	 * @return The logo URI, {@code null} if not specified.
	 */
	public URI getLogoURI() {
		return logoURI;
	}
	
	
	/**
	 * Sets the logo URI. Corresponds to the {@code logo_uri} metadata
	 * field.
	 *
	 * @param logoURI The logo URI, {@code null} if not specified.
	 */
	public void setLogoURI(final URI logoURI) {
		this.logoURI = logoURI;
	}
	
	
	/**
	 * Gets the conditions and policies documentation URI. Corresponds to
	 * the {@code policy_uri} metadata field.
	 *
	 * @return The policy URI, {@code null} if not specified.
	 */
	public URI getPolicyURI() {
		return policyURI;
	}
	
	
	/**
	 * Sets the conditions and policies documentation URI. Corresponds to
	 * the {@code policy_uri} metadata field.
	 *
	 * @param policyURI The policy URI, {@code null} if not specified.
	 */
	public void setPolicyURI(final URI policyURI) {
		this.policyURI = policyURI;
	}
	
	
	/**
	 * Gets the homepage URI. Corresponds to the {@code homepage_uri}
	 * metadata field.
	 *
	 * @return The homepage URI, {@code null} if not specified.
	 */
	public URI getHomepageURI() {
		return homepageURI;
	}
	
	
	/**
	 * Sets the homepage URI. Corresponds to the {@code homepage_uri}
	 * metadata field.
	 *
	 * @param homepageURI The homepage URI, {@code null} if not specified.
	 */
	public void setHomepageURI(final URI homepageURI) {
		this.homepageURI = homepageURI;
	}


	/**
	 * Gets the specified custom metadata field.
	 *
	 * @param name The field name. Must not be {@code null}.
	 *
	 * @return The field value, typically serialisable to a JSON entity,
	 *         {@code null} if none.
	 */
	public Object getCustomField(final String name) {

		return customFields.get(name);
	}


	/**
	 * Gets the custom metadata fields.
	 *
	 * @return The custom metadata fields, as a JSON object, empty object
	 *         if none.
	 */
	public JSONObject getCustomFields() {

		return customFields;
	}


	/**
	 * Sets the specified custom metadata field.
	 *
	 * @param name  The field name. Must not be {@code null}.
	 * @param value The field value. Should serialise to a JSON entity.
	 */
	public void setCustomField(final String name, final Object value) {

		customFields.put(name, value);
	}


	/**
	 * Sets the custom metadata fields.
	 *
	 * @param customFields The custom metadata fields, as a JSON object,
	 *                     empty object if none. Must not be {@code null}.
	 */
	public void setCustomFields(final JSONObject customFields) {

		if (customFields == null)
			throw new IllegalArgumentException("The custom fields JSON object must not be null");

		this.customFields = customFields;
	}
	
	
	/**
	 * Returns a JSON object representation of this federation entity
	 * metadata.
	 *
	 * <p>Example:
	 *
	 * <pre>
	 * {
	 *   "federation_fetch_endpoint"             : "https://example.com/federation_fetch",
	 *   "federation_list_endpoint"              : "https://example.com/federation_list",
	 *   "federation_trust_mark_status_endpoint" : "https://example.com/federation_status",
	 *   "organization_name"                     : "The Example Corporation",
	 *   "homepage_uri"                          : "https://www.example.com"
	 * }
	 * </pre>
	 *
	 * @return The JSON object.
	 */
	public JSONObject toJSONObject() {
		
		JSONObject o = new JSONObject(customFields);

		if (getFederationFetchEndpointURI() != null) {
			o.put("federation_fetch_endpoint", getFederationFetchEndpointURI().toString());
		}
		if (getFederationResolveEndpointURI() != null) {
			o.put("federation_resolve_endpoint", getFederationResolveEndpointURI().toString());
		}
		if (getFederationListEndpointURI() != null) {
			o.put("federation_list_endpoint", getFederationListEndpointURI().toString());
		}
		if (getFederationTrustMarkStatusEndpointURI() != null) {
			o.put("federation_trust_mark_status_endpoint", getFederationTrustMarkStatusEndpointURI().toString());
		}
		if (getFederationTrustMarkListEndpointURI() != null) {
			o.put("federation_trust_mark_list_endpoint", getFederationTrustMarkListEndpointURI().toString());
		}
		if (getFederationTrustMarkEndpointURI() != null) {
			o.put("federation_trust_mark_endpoint", getFederationTrustMarkEndpointURI().toString());
		}
		if (getFederationHistoricalKeysEndpointURI() != null) {
			o.put("federation_historical_keys_endpoint", getFederationHistoricalKeysEndpointURI().toString());
		}
		if (getOrganizationName() != null) {
			o.put("organization_name", getOrganizationName());
		}
		if (getContacts() != null) {
			o.put("contacts", getContacts());
		}
		if (getLogoURI() != null) {
			o.put("logo_uri", getLogoURI().toString());
		}
		if (getPolicyURI() != null) {
			o.put("policy_uri", getPolicyURI().toString());
		}
		if (getHomepageURI() != null) {
			o.put("homepage_uri", getHomepageURI().toString());
		}
		return o;
	}


	@Override
	public String toString() {
		return toJSONObject().toJSONString();
	}


	/**
	 * Parses a federation entity metadata from the specified a JSON
	 * object.
	 *
	 * <p>Example:
	 *
	 * <pre>
	 * {
	 *   "federation_fetch_endpoint"             : "https://example.com/federation_fetch",
	 *   "federation_list_endpoint"              : "https://example.com/federation_list",
	 *   "federation_trust_mark_status_endpoint" : "https://example.com/federation_status",
	 *   "organization_name"                     : "The Example Corporation",
	 *   "homepage_uri"                          : "https://www.example.com"
	 * }
	 * </pre>
	 *
	 * @param jsonObject The JSON object. Must not be {@code null}.
	 *
	 * @return The federation entity metadata.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static FederationEntityMetadata parse(final JSONObject jsonObject)
		throws ParseException {
		
		FederationEntityMetadata metadata = new FederationEntityMetadata();
		metadata.setFederationFetchEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_fetch_endpoint", null));
		metadata.setFederationResolveEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_resolve_endpoint", null));
		metadata.setFederationListEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_list_endpoint", null));
		metadata.setFederationTrustMarkStatusEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_trust_mark_status_endpoint", null));
		metadata.setFederationTrustMarkListEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_trust_mark_list_endpoint", null));
		metadata.setFederationTrustMarkEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_trust_mark_endpoint", null));
		metadata.setFederationHistoricalKeysEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_historical_keys_endpoint", null));
		metadata.setOrganizationName(JSONObjectUtils.getString(jsonObject, "organization_name", null));
		metadata.setContacts(JSONObjectUtils.getStringList(jsonObject, "contacts", null));
		metadata.setLogoURI(JSONObjectUtils.getURI(jsonObject, "logo_uri", null));
		metadata.setPolicyURI(JSONObjectUtils.getURI(jsonObject, "policy_uri", null));
		metadata.setHomepageURI(JSONObjectUtils.getURI(jsonObject, "homepage_uri", null));

		for (Map.Entry<String, Object> en: jsonObject.entrySet()) {
			if (! getRegisteredParameterNames().contains(en.getKey())) {
				metadata.setCustomField(en.getKey(), en.getValue());
			}
		}

		return metadata;
	}
	
	
	/**
	 * Parses a federation entity metadata from the specified JSON object
	 * string.
	 *
	 * <p>Example:
	 *
	 * <pre>
	 * {
	 *   "federation_fetch_endpoint"             : "https://example.com/federation_fetch",
	 *   "federation_list_endpoint"              : "https://example.com/federation_list",
	 *   "federation_trust_mark_status_endpoint" : "https://example.com/federation_status",
	 *   "organization_name"                     : "The Example Corporation",
	 *   "homepage_uri"                          : "https://www.example.com"
	 * }
	 * </pre>
	 *
	 * @param json The JSON object string. Must not be {@code null}.
	 *
	 * @return The federation entity metadata.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static FederationEntityMetadata parse(final String json)
		throws ParseException {
		
		return parse(JSONObjectUtils.parse(json));
	}
}
