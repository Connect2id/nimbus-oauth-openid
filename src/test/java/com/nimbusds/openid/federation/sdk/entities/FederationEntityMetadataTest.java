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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.entities.FederationEntityMetadata;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Arrays;
import java.util.List;


public class FederationEntityMetadataTest extends TestCase {


	public void testRegisteredParameterNames() {

		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_fetch_endpoint"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_resolve_endpoint"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_list_endpoint"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_trust_mark_status_endpoint"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_trust_mark_list_endpoint"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_trust_mark_endpoint"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_historical_keys_endpoint"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("organization_name"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("contacts"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("logo_uri"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("policy_uri"));
		assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("homepage_uri"));
		assertEquals(12, FederationEntityMetadata.getRegisteredParameterNames().size());
	}
	
	
	public void testGettersAndSetters() throws ParseException {

		FederationEntityMetadata metadata = new FederationEntityMetadata();

		assertNull(metadata.getFederationFetchEndpointURI());
		URI fetchEndpoint = URI.create("https://c2id.com/fed/fetch");
		metadata.setFederationFetchEndpointURI(fetchEndpoint);
		assertEquals(fetchEndpoint, metadata.getFederationFetchEndpointURI());

		assertNull(metadata.getFederationResolveEndpointURI());
		URI resolveEndpoint = URI.create("https://c2id.com/fed/resolve");
		metadata.setFederationResolveEndpointURI(resolveEndpoint);
		assertEquals(resolveEndpoint, metadata.getFederationResolveEndpointURI());
		
		assertNull(metadata.getFederationListEndpointURI());
		URI listEndpoint = URI.create("https://c2id.com/fed/list");
		metadata.setFederationListEndpointURI(listEndpoint);
		assertEquals(listEndpoint, metadata.getFederationListEndpointURI());
		
		assertNull(metadata.getFederationTrustMarkStatusEndpointURI());
		URI tmStatusEndpoint = URI.create("https://c2id.com/fed/tm-status");
		metadata.setFederationTrustMarkStatusEndpointURI(tmStatusEndpoint);
		assertEquals(tmStatusEndpoint, metadata.getFederationTrustMarkStatusEndpointURI());

		assertNull(metadata.getFederationTrustMarkListEndpointURI());
		URI tmListEndpoint = URI.create("https://c2id.com/fed/tm-list");
		metadata.setFederationTrustMarkListEndpointURI(tmListEndpoint);
		assertEquals(tmListEndpoint, metadata.getFederationTrustMarkListEndpointURI());

		assertNull(metadata.getFederationTrustMarkEndpointURI());
		URI tmEndpoint = URI.create("https://c2id.com/fed/tm");
		metadata.setFederationTrustMarkEndpointURI(tmEndpoint);
		assertEquals(tmEndpoint, metadata.getFederationTrustMarkEndpointURI());

		assertNull(metadata.getFederationHistoricalKeysEndpointURI());
		URI historicalKeysEndpoint = URI.create("https://c2id.com/fed/old-keys");
		metadata.setFederationHistoricalKeysEndpointURI(historicalKeysEndpoint);
		assertEquals(historicalKeysEndpoint, metadata.getFederationHistoricalKeysEndpointURI());
		
		assertNull(metadata.getOrganizationName());
		String name = "Org name";
		metadata.setOrganizationName(name);
		assertEquals(name, metadata.getOrganizationName());
		
		assertNull(metadata.getContacts());
		List<String> contacts = Arrays.asList("federation@c2id.com", "+359102030");
		metadata.setContacts(contacts);
		assertEquals(contacts, metadata.getContacts());
		
		assertNull(metadata.getLogoURI());
		URI logoURI = URI.create("https://c2id.com/federation-logo.png");
		metadata.setLogoURI(logoURI);
		assertEquals(logoURI, metadata.getLogoURI());
		
		assertNull(metadata.getPolicyURI());
		URI policyURI = URI.create("https://c2id.com/federation-policy.html");
		metadata.setPolicyURI(policyURI);
		assertEquals(policyURI, metadata.getPolicyURI());
		
		assertNull(metadata.getHomepageURI());
		URI homepageURI = URI.create("https://c2id.com");
		metadata.setHomepageURI(homepageURI);
		assertEquals(homepageURI, metadata.getHomepageURI());

		assertTrue(metadata.getCustomFields().isEmpty());
		
		JSONObject jsonObject = metadata.toJSONObject();
		assertEquals(fetchEndpoint.toString(), jsonObject.get("federation_fetch_endpoint"));
		assertEquals(resolveEndpoint.toString(), jsonObject.get("federation_resolve_endpoint"));
		assertEquals(listEndpoint.toString(), jsonObject.get("federation_list_endpoint"));
		assertEquals(tmStatusEndpoint.toString(), jsonObject.get("federation_trust_mark_status_endpoint"));
		assertEquals(tmListEndpoint.toString(), jsonObject.get("federation_trust_mark_list_endpoint"));
		assertEquals(tmEndpoint.toString(), jsonObject.get("federation_trust_mark_endpoint"));
		assertEquals(historicalKeysEndpoint.toString(), jsonObject.get("federation_historical_keys_endpoint"));
		assertEquals(name, jsonObject.get("organization_name"));
		assertEquals(contacts, JSONObjectUtils.getStringList(jsonObject, "contacts"));
		assertEquals(logoURI.toString(), jsonObject.get("logo_uri"));
		assertEquals(policyURI.toString(), jsonObject.get("policy_uri"));
		assertEquals(homepageURI.toString(), jsonObject.get("homepage_uri"));
		
		metadata = FederationEntityMetadata.parse(metadata.toJSONObject().toJSONString());
		
		assertEquals(fetchEndpoint, metadata.getFederationFetchEndpointURI());
		assertEquals(resolveEndpoint, metadata.getFederationResolveEndpointURI());
		assertEquals(listEndpoint, metadata.getFederationListEndpointURI());
		assertEquals(tmStatusEndpoint, metadata.getFederationTrustMarkStatusEndpointURI());
		assertEquals(tmListEndpoint, metadata.getFederationTrustMarkListEndpointURI());
		assertEquals(tmEndpoint, metadata.getFederationTrustMarkEndpointURI());
		assertEquals(historicalKeysEndpoint, metadata.getFederationHistoricalKeysEndpointURI());
		assertEquals(contacts, metadata.getContacts());
		assertEquals(logoURI, metadata.getLogoURI());
		assertEquals(policyURI, metadata.getPolicyURI());
		assertEquals(homepageURI, metadata.getHomepageURI());

		assertEquals(metadata.toString(), FederationEntityMetadata.parse(metadata.toString()).toString());

		assertTrue(metadata.getCustomFields().isEmpty());
	}


	public void testParseEmptyJSONObject() throws ParseException {

		FederationEntityMetadata metadata = FederationEntityMetadata.parse("{}");
		assertEquals("{}", metadata.toString());
	}


	public void testWithCustomField() throws ParseException {

		FederationEntityMetadata metadata = new FederationEntityMetadata();
		assertTrue(metadata.getCustomFields().isEmpty());

		assertNull(metadata.getCustomField("x_param"));
		metadata.setCustomField("x_param", "123");
		assertEquals("123", metadata.getCustomField("x_param"));

		assertEquals("123", metadata.getCustomFields().get("x_param"));
		assertEquals(1, metadata.getCustomFields().size());

		JSONObject jsonObject = metadata.toJSONObject();
		assertEquals("123", jsonObject.get("x_param"));
		assertEquals(1, jsonObject.size());

		FederationEntityMetadata parsed = FederationEntityMetadata.parse(jsonObject.toJSONString());

		assertEquals("123", parsed.getCustomField("x_param"));

		assertEquals("123", parsed.getCustomFields().get("x_param"));
		assertEquals(1, parsed.getCustomFields().size());

		assertEquals(metadata.toJSONObject(), parsed.toJSONObject());
	}


	public void testWithStandardAndTwoCustomFields() throws ParseException {

		FederationEntityMetadata metadata = new FederationEntityMetadata();
		assertTrue(metadata.getCustomFields().isEmpty());

		URI fetchEndpoint = URI.create("https://c2id.com/fed/fetch");
		metadata.setFederationFetchEndpointURI(fetchEndpoint);
		assertEquals(fetchEndpoint, metadata.getFederationFetchEndpointURI());

		assertNull(metadata.getCustomField("x_param"));
		metadata.setCustomField("x_param", "123");
		assertEquals("123", metadata.getCustomField("x_param"));

		assertNull(metadata.getCustomField("y_param"));
		metadata.setCustomField("y_param", "456");
		assertEquals("456", metadata.getCustomField("y_param"));

		assertEquals("123", metadata.getCustomFields().get("x_param"));
		assertEquals("456", metadata.getCustomFields().get("y_param"));
		assertEquals(2, metadata.getCustomFields().size());

		JSONObject jsonObject = metadata.toJSONObject();
		assertEquals(fetchEndpoint.toString(), jsonObject.get("federation_fetch_endpoint"));
		assertEquals("123", jsonObject.get("x_param"));
		assertEquals("456", jsonObject.get("y_param"));
		assertEquals(3, jsonObject.size());

		FederationEntityMetadata parsed = FederationEntityMetadata.parse(jsonObject.toJSONString());

		assertEquals(fetchEndpoint, parsed.getFederationFetchEndpointURI());

		assertEquals("123", parsed.getCustomField("x_param"));
		assertEquals("456", parsed.getCustomField("y_param"));

		assertEquals("123", parsed.getCustomFields().get("x_param"));
		assertEquals("456", parsed.getCustomFields().get("y_param"));
		assertEquals(2, parsed.getCustomFields().size());

		assertEquals(metadata.toJSONObject(), parsed.toJSONObject());
	}


	public void testSetCustomFields() {

		FederationEntityMetadata metadata = new FederationEntityMetadata();
		assertTrue(metadata.getCustomFields().isEmpty());

		JSONObject customFields = new JSONObject();
		customFields.put("x_param", "123");
		customFields.put("y_param", "456");
		customFields.put("z_param", "789");

		metadata.setCustomFields(customFields);
		assertEquals(customFields, metadata.getCustomFields());
	}
	
	
	public void testParseExample_1()
		throws ParseException {
		
		String json =
			"{" +
			"  \"federation_fetch_endpoint\": \"https://example.com/federation_fetch\"," +
			"  \"federation_list_endpoint\": \"https://example.com/federation_list\"," +
			"  \"organization_name\": \"The example cooperation\"," +
			"  \"homepage_uri\": \"https://www.example.com\"" +
			"}";
		
		FederationEntityMetadata metadata = FederationEntityMetadata.parse(json);
		
		assertEquals(URI.create("https://example.com/federation_fetch"), metadata.getFederationFetchEndpointURI());
		assertEquals(URI.create("https://example.com/federation_list"), metadata.getFederationListEndpointURI());
		assertEquals("The example cooperation", metadata.getOrganizationName());
		assertEquals(URI.create("https://www.example.com"), metadata.getHomepageURI());
	}
	
	
	public void testParseExample_2()
		throws ParseException {
		
		String json =
			"{" +
			"  \"federation_fetch_endpoint\": \"https://example.com/federation_fetch\"," +
			"  \"federation_list_endpoint\": \"https://example.com/federation_list\"," +
			"  \"federation_trust_mark_status_endpoint\": \"https://example.com/status\"," +
			"  \"organization_name\": \"The example cooperation\"," +
			"  \"homepage_uri\": \"https://www.example.com\"" +
			"}";
		
		FederationEntityMetadata metadata = FederationEntityMetadata.parse(json);
		
		assertEquals(URI.create("https://example.com/federation_fetch"), metadata.getFederationFetchEndpointURI());
		assertEquals(URI.create("https://example.com/federation_list"), metadata.getFederationListEndpointURI());
		assertEquals(URI.create("https://example.com/status"), metadata.getFederationTrustMarkStatusEndpointURI());
		assertEquals("The example cooperation", metadata.getOrganizationName());
		assertEquals(URI.create("https://www.example.com"), metadata.getHomepageURI());
	}
}
