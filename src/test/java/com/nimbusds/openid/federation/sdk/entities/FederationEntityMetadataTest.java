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


import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class FederationEntityMetadataTest {


        @Test
        void registeredParameterNames() {

                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_fetch_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_list_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_extended_list_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_resolve_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_trust_mark_status_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_trust_mark_list_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_trust_mark_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("federation_historical_keys_endpoint"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("endpoint_auth_signing_alg_values_supported"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("organization_name"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("display_name"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("description"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("keywords"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("contacts"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("logo_uri"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("policy_uri"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("information_uri"));
                assertTrue(FederationEntityMetadata.getRegisteredParameterNames().contains("organization_uri"));
                assertEquals(18, FederationEntityMetadata.getRegisteredParameterNames().size());
        }


        @Test
        void gettersAndSetters()
                throws Exception {

                FederationEntityMetadata metadata = new FederationEntityMetadata();

                assertNull(metadata.getFetchEndpointURI());
                URI fetchEndpoint = URI.create("https://c2id.com/fed/fetch");
                metadata.setFetchEndpointURI(fetchEndpoint);
                assertEquals(fetchEndpoint, metadata.getFetchEndpointURI());

                assertNull(metadata.getListEndpointURI());
                URI listEndpoint = URI.create("https://c2id.com/fed/list");
                metadata.setListEndpointURI(listEndpoint);
                assertEquals(listEndpoint, metadata.getListEndpointURI());

                assertNull(metadata.getExtendedListEndpointURI());
                URI extendedListEndpoint = URI.create("https://c2id.com/fed/extended-list");
                metadata.setExtendedListEndpointURI(extendedListEndpoint);
                assertEquals(extendedListEndpoint, metadata.getExtendedListEndpointURI());

                assertNull(metadata.getResolveEndpointURI());
                URI resolveEndpoint = URI.create("https://c2id.com/fed/resolve");
                metadata.setResolveEndpointURI(resolveEndpoint);
                assertEquals(resolveEndpoint, metadata.getResolveEndpointURI());

                assertNull(metadata.getTrustMarkStatusEndpointURI());
                URI tmStatusEndpoint = URI.create("https://c2id.com/fed/tm-status");
                metadata.setTrustMarkStatusEndpointURI(tmStatusEndpoint);
                assertEquals(tmStatusEndpoint, metadata.getTrustMarkStatusEndpointURI());

                assertNull(metadata.getTrustMarkListEndpointURI());
                URI tmListEndpoint = URI.create("https://c2id.com/fed/tm-list");
                metadata.setTrustMarkListEndpointURI(tmListEndpoint);
                assertEquals(tmListEndpoint, metadata.getTrustMarkListEndpointURI());

                assertNull(metadata.getTrustMarkEndpointURI());
                URI tmEndpoint = URI.create("https://c2id.com/fed/tm");
                metadata.setTrustMarkEndpointURI(tmEndpoint);
                assertEquals(tmEndpoint, metadata.getTrustMarkEndpointURI());

                assertNull(metadata.getHistoricalKeysEndpointURI());
                URI historicalKeysEndpoint = URI.create("https://c2id.com/fed/old-keys");
                metadata.setHistoricalKeysEndpointURI(historicalKeysEndpoint);
                assertEquals(historicalKeysEndpoint, metadata.getHistoricalKeysEndpointURI());

                assertNull(metadata.getAuthJWSAlgs());
                List<JWSAlgorithm> authJWSAlgs = Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.ES256);
                metadata.setAuthJWSAlgs(authJWSAlgs);
                assertEquals(authJWSAlgs, metadata.getAuthJWSAlgs());

                assertNull(metadata.getOrganizationName());
                String orgName = "Org name";
                metadata.setOrganizationName(orgName);
                assertEquals(orgName, metadata.getOrganizationName());

                assertNull(metadata.getDisplayName());
                String displayName = "Display name";
                metadata.setDisplayName(displayName);
                assertEquals(displayName, metadata.getDisplayName());

                assertNull(metadata.getDescription());
                String description = "Description";
                metadata.setDescription(description);
                assertEquals(description, metadata.getDescription());

                assertNull(metadata.getKeywords());
                List<String> keywords = Arrays.asList("ekyc", "eidas");
                metadata.setKeywords(keywords);
                assertEquals(keywords, metadata.getKeywords());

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

                assertNull(metadata.getInformationURI());
                URI informationURI = URI.create("https://c2id.com/federation-info.html");
                metadata.setInformationURI(informationURI);
                assertEquals(informationURI, metadata.getInformationURI());

                assertNull(metadata.getOrganizationURI());
                URI orgURI = URI.create("https://c2id.com");
                metadata.setOrganizationURI(orgURI);
                assertEquals(orgURI, metadata.getOrganizationURI());

                assertTrue(metadata.getCustomFields().isEmpty());

                JSONObject jsonObject = metadata.toJSONObject();

                assertEquals(18, jsonObject.size());

                assertEquals(fetchEndpoint.toString(), jsonObject.get("federation_fetch_endpoint"));
                assertEquals(listEndpoint.toString(), jsonObject.get("federation_list_endpoint"));
                assertEquals(extendedListEndpoint.toString(), jsonObject.get("federation_extended_list_endpoint"));
                assertEquals(resolveEndpoint.toString(), jsonObject.get("federation_resolve_endpoint"));
                assertEquals(tmStatusEndpoint.toString(), jsonObject.get("federation_trust_mark_status_endpoint"));
                assertEquals(tmListEndpoint.toString(), jsonObject.get("federation_trust_mark_list_endpoint"));
                assertEquals(tmEndpoint.toString(), jsonObject.get("federation_trust_mark_endpoint"));
                assertEquals(historicalKeysEndpoint.toString(), jsonObject.get("federation_historical_keys_endpoint"));
                assertEquals(authJWSAlgs, JSONObjectUtils.getJWSAlgList(jsonObject, "endpoint_auth_signing_alg_values_supported", false));
                assertEquals(orgName, jsonObject.get("organization_name"));
                assertEquals(displayName, jsonObject.get("display_name"));
                assertEquals(description, jsonObject.get("description"));
                assertEquals(keywords, JSONObjectUtils.getStringList(jsonObject, "keywords"));
                assertEquals(contacts, JSONObjectUtils.getStringList(jsonObject, "contacts"));
                assertEquals(logoURI.toString(), jsonObject.get("logo_uri"));
                assertEquals(policyURI.toString(), jsonObject.get("policy_uri"));
                assertEquals(informationURI.toString(), jsonObject.get("information_uri"));
                assertEquals(orgURI.toString(), jsonObject.get("organization_uri"));

                metadata = FederationEntityMetadata.parse(metadata.toJSONObject().toJSONString());

                assertEquals(fetchEndpoint, metadata.getFetchEndpointURI());
                assertEquals(listEndpoint, metadata.getListEndpointURI());
                assertEquals(extendedListEndpoint, metadata.getExtendedListEndpointURI());
                assertEquals(resolveEndpoint, metadata.getResolveEndpointURI());
                assertEquals(tmStatusEndpoint, metadata.getTrustMarkStatusEndpointURI());
                assertEquals(tmListEndpoint, metadata.getTrustMarkListEndpointURI());
                assertEquals(tmEndpoint, metadata.getTrustMarkEndpointURI());
                assertEquals(historicalKeysEndpoint, metadata.getHistoricalKeysEndpointURI());
                assertEquals(authJWSAlgs, metadata.getAuthJWSAlgs());
                assertEquals(orgName, metadata.getOrganizationName());
                assertEquals(displayName, metadata.getDisplayName());
                assertEquals(description, metadata.getDescription());
                assertEquals(keywords, metadata.getKeywords());
                assertEquals(contacts, metadata.getContacts());
                assertEquals(logoURI, metadata.getLogoURI());
                assertEquals(policyURI, metadata.getPolicyURI());
                assertEquals(informationURI, metadata.getInformationURI());
                assertEquals(orgURI, metadata.getOrganizationURI());

                assertEquals(metadata.toString(), FederationEntityMetadata.parse(metadata.toString()).toString());

                assertTrue(metadata.getCustomFields().isEmpty());
        }


        @Test
        void parseEmptyJSONObject()
                throws Exception {

                FederationEntityMetadata metadata = FederationEntityMetadata.parse("{}");
                assertEquals("{}", metadata.toString());
        }


        @Test
        void withCustomField()
                throws Exception {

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


        @Test
        void withStandardAndTwoCustomFields()
                throws Exception {

                FederationEntityMetadata metadata = new FederationEntityMetadata();
                assertTrue(metadata.getCustomFields().isEmpty());

                URI fetchEndpoint = URI.create("https://c2id.com/fed/fetch");
                metadata.setFetchEndpointURI(fetchEndpoint);
                assertEquals(fetchEndpoint, metadata.getFetchEndpointURI());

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

                assertEquals(fetchEndpoint, parsed.getFetchEndpointURI());

                assertEquals("123", parsed.getCustomField("x_param"));
                assertEquals("456", parsed.getCustomField("y_param"));

                assertEquals("123", parsed.getCustomFields().get("x_param"));
                assertEquals("456", parsed.getCustomFields().get("y_param"));
                assertEquals(2, parsed.getCustomFields().size());

                assertEquals(metadata.toJSONObject(), parsed.toJSONObject());
        }


        @Test
        void setCustomFields() {

                FederationEntityMetadata metadata = new FederationEntityMetadata();
                assertTrue(metadata.getCustomFields().isEmpty());

                JSONObject customFields = new JSONObject();
                customFields.put("x_param", "123");
                customFields.put("y_param", "456");
                customFields.put("z_param", "789");

                metadata.setCustomFields(customFields);
                assertEquals(customFields, metadata.getCustomFields());
        }


        @Test
        void parseExample1()
                throws Exception {

                String json =
                        "{" +
                                "  \"federation_fetch_endpoint\": \"https://example.com/federation_fetch\"," +
                                "  \"federation_list_endpoint\": \"https://example.com/federation_list\"," +
                                "  \"organization_name\": \"The example cooperation\"," +
                                "  \"organization_uri\": \"https://www.example.com\"" +
                                "}";

                FederationEntityMetadata metadata = FederationEntityMetadata.parse(json);

                assertEquals(URI.create("https://example.com/federation_fetch"), metadata.getFetchEndpointURI());
                assertEquals(URI.create("https://example.com/federation_list"), metadata.getListEndpointURI());
                assertEquals("The example cooperation", metadata.getOrganizationName());
                assertEquals(URI.create("https://www.example.com"), metadata.getOrganizationURI());
        }


        @Test
        void parseExample2()
                throws Exception {

                String json =
                        "{" +
                                "  \"federation_fetch_endpoint\": \"https://example.com/federation_fetch\"," +
                                "  \"federation_list_endpoint\": \"https://example.com/federation_list\"," +
                                "  \"federation_trust_mark_status_endpoint\": \"https://example.com/status\"," +
                                "  \"organization_name\": \"The example cooperation\"," +
                                "  \"organization_uri\": \"https://www.example.com\"" +
                                "}";

                FederationEntityMetadata metadata = FederationEntityMetadata.parse(json);

                assertEquals(URI.create("https://example.com/federation_fetch"), metadata.getFetchEndpointURI());
                assertEquals(URI.create("https://example.com/federation_list"), metadata.getListEndpointURI());
                assertEquals(URI.create("https://example.com/status"), metadata.getTrustMarkStatusEndpointURI());
                assertEquals("The example cooperation", metadata.getOrganizationName());
                assertEquals(URI.create("https://www.example.com"), metadata.getOrganizationURI());
        }


        @Test
        void parseExample3()
                throws Exception {

                String json =
                        "{" +
                                "  \"federation_fetch_endpoint\":" +
                                "    \"https://amanita.caesarea.example.com/federation_fetch\"," +
                                "  \"federation_list_endpoint\":" +
                                "    \"https://amanita.caesarea.example.com/federation_list\"," +
                                "  \"federation_trust_mark_status_endpoint\": \"https://amanita.caesarea.example.com/status\"," +
                                "  \"federation_trust_mark_list_endpoint\": \"https://amanita.caesarea.example.com/trust_marked_list\"," +
                                "  \"organization_name\": \"Ovulo Mushroom\"," +
                                "  \"organization_uri\": \"https://amanita.caesarea.example.com\"" +
                                "}";

                FederationEntityMetadata metadata = FederationEntityMetadata.parse(json);

                assertEquals(URI.create("https://amanita.caesarea.example.com/federation_fetch"), metadata.getFetchEndpointURI());
                assertEquals(URI.create("https://amanita.caesarea.example.com/federation_list"), metadata.getListEndpointURI());
                assertEquals(URI.create("https://amanita.caesarea.example.com/status"), metadata.getTrustMarkStatusEndpointURI());
                assertEquals(URI.create("https://amanita.caesarea.example.com/trust_marked_list"), metadata.getTrustMarkListEndpointURI());
                assertEquals("Ovulo Mushroom", metadata.getOrganizationName());
                assertEquals(URI.create("https://amanita.caesarea.example.com"), metadata.getOrganizationURI());
        }


        @Test
        void authJWSAlgsRejectNone() {

                try {
                        new FederationEntityMetadata()
                                .setAuthJWSAlgs(Collections.singletonList(new JWSAlgorithm("none")));
                        fail();
                } catch (IllegalArgumentException expected) {
                        assertEquals("JWS algorithm must not be none", expected.getMessage());
                }

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("endpoint_auth_signing_alg_values_supported", Collections.singletonList("none"));
                try {
                        FederationEntityMetadata.parse(jsonObject);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid federation entity metadata: JSON object member with key endpoint_auth_signing_alg_values_supported contains JWS algorithm none", e.getMessage());
                }
        }


        @Test
        void rejectListsWithNullItems() {

                try {
                        new FederationEntityMetadata()
                                .setAuthJWSAlgs(Arrays.asList(JWSAlgorithm.RS256, null));
                        fail();
                } catch (IllegalArgumentException expected) {
                        assertEquals("The collection must not contain null items", expected.getMessage());
                }

                try {
                        new FederationEntityMetadata()
                                .setKeywords(Arrays.asList("ekyc", null));
                        fail();
                } catch (IllegalArgumentException expected) {
                        assertEquals("The collection must not contain null items", expected.getMessage());
                }

                try {
                        new FederationEntityMetadata()
                                .setContacts(Arrays.asList("federation@c2id.com", null));
                        fail();
                } catch (IllegalArgumentException expected) {
                        assertEquals("The collection must not contain null items", expected.getMessage());
                }
        }

        @Test
        void languageTaggedInformationalMetadata_isolationBetweenTags()
                throws Exception {

                LangTag de = LangTag.parse("de");
                LangTag fr = LangTag.parse("fr");
                FederationEntityMetadata metadata = new FederationEntityMetadata();

                metadata.setOrganizationName("Organisation", de);
                metadata.setDisplayName("Anzeigename", de);
                metadata.setDescription("Beschreibung", de);
                metadata.setKeywords(Arrays.asList("Stichwort", "Kategorie"), de);
                metadata.setContacts(Collections.singletonList("kontakt@example.com"), de);
                metadata.setLogoURI(URI.create("https://example.com/de/logo.png"), de);
                metadata.setPolicyURI(URI.create("https://example.com/de/policy"), de);
                metadata.setInformationURI(URI.create("https://example.com/de/info"), de);
                metadata.setOrganizationURI(URI.create("https://example.com/de"), de);

                metadata.setOrganizationName("Organisation française", fr);
                metadata.setDisplayName("Nom affiché", fr);
                metadata.setDescription("Description française", fr);
                metadata.setKeywords(Arrays.asList("mot-clé", "catégorie"), fr);
                metadata.setContacts(Collections.singletonList("contact-fr@example.com"), fr);
                metadata.setLogoURI(URI.create("https://example.com/fr/logo.png"), fr);
                metadata.setPolicyURI(URI.create("https://example.com/fr/policy"), fr);
                metadata.setInformationURI(URI.create("https://example.com/fr/info"), fr);
                metadata.setOrganizationURI(URI.create("https://example.com/fr"), fr);

                JSONObject jsonObject = metadata.toJSONObject();
                assertEquals("Organisation", jsonObject.get("organization_name#de"));
                assertEquals("Anzeigename", jsonObject.get("display_name#de"));
                assertEquals("Beschreibung", jsonObject.get("description#de"));
                assertEquals(Arrays.asList("Stichwort", "Kategorie"),
                        JSONObjectUtils.getStringList(jsonObject, "keywords#de"));
                assertEquals(Collections.singletonList("kontakt@example.com"),
                        JSONObjectUtils.getStringList(jsonObject, "contacts#de"));
                assertEquals("https://example.com/de/logo.png", jsonObject.get("logo_uri#de"));
                assertEquals("https://example.com/de/policy", jsonObject.get("policy_uri#de"));
                assertEquals("https://example.com/de/info", jsonObject.get("information_uri#de"));
                assertEquals("https://example.com/de", jsonObject.get("organization_uri#de"));
                assertEquals("Organisation française", jsonObject.get("organization_name#fr"));
                assertEquals("Nom affiché", jsonObject.get("display_name#fr"));
                assertEquals("Description française", jsonObject.get("description#fr"));
                assertEquals(Arrays.asList("mot-clé", "catégorie"),
                        JSONObjectUtils.getStringList(jsonObject, "keywords#fr"));
                assertEquals(Collections.singletonList("contact-fr@example.com"),
                        JSONObjectUtils.getStringList(jsonObject, "contacts#fr"));
                assertEquals("https://example.com/fr/logo.png", jsonObject.get("logo_uri#fr"));
                assertEquals("https://example.com/fr/policy", jsonObject.get("policy_uri#fr"));
                assertEquals("https://example.com/fr/info", jsonObject.get("information_uri#fr"));
                assertEquals("https://example.com/fr", jsonObject.get("organization_uri#fr"));

                ReadOnlyFederationEntityMetadata parsed =
                        FederationEntityMetadata.parse(jsonObject);
                assertEquals("Organisation", parsed.getOrganizationName(de));
                assertEquals("Anzeigename", parsed.getDisplayName(de));
                assertEquals("Beschreibung", parsed.getDescription(de));
                assertEquals(Arrays.asList("Stichwort", "Kategorie"), parsed.getKeywords(de));
                assertEquals(Collections.singletonList("kontakt@example.com"), parsed.getContacts(de));
                assertEquals(URI.create("https://example.com/de/logo.png"), parsed.getLogoURI(de));
                assertEquals(URI.create("https://example.com/de/policy"), parsed.getPolicyURI(de));
                assertEquals(URI.create("https://example.com/de/info"), parsed.getInformationURI(de));
                assertEquals(URI.create("https://example.com/de"), parsed.getOrganizationURI(de));

                assertEquals("Organisation française", parsed.getOrganizationName(fr));
                assertEquals("Nom affiché", parsed.getDisplayName(fr));
                assertEquals("Description française", parsed.getDescription(fr));
                assertEquals(Arrays.asList("mot-clé", "catégorie"), parsed.getKeywords(fr));
                assertEquals(Collections.singletonList("contact-fr@example.com"), parsed.getContacts(fr));
                assertEquals(URI.create("https://example.com/fr/logo.png"), parsed.getLogoURI(fr));
                assertEquals(URI.create("https://example.com/fr/policy"), parsed.getPolicyURI(fr));
                assertEquals(URI.create("https://example.com/fr/info"), parsed.getInformationURI(fr));
                assertEquals(URI.create("https://example.com/fr"), parsed.getOrganizationURI(fr));

                assertEquals(2, parsed.getOrganizationNameEntries().size());
                assertEquals(2, parsed.getDisplayNameEntries().size());
                assertEquals(2, parsed.getDescriptionEntries().size());
                assertEquals(2, parsed.getKeywordsEntries().size());
                assertEquals(2, parsed.getContactsEntries().size());
                assertEquals(2, parsed.getLogoURIEntries().size());
                assertEquals(2, parsed.getPolicyURIEntries().size());
                assertEquals(2, parsed.getInformationURIEntries().size());
                assertEquals(2, parsed.getOrganizationURIEntries().size());
                assertTrue(parsed.getCustomFields().isEmpty());
        }


        @Test
        void languageTaggedInformationalMetadata_isolationBetweenNonTaggedAndTagged()
                throws Exception {

                LangTag de = LangTag.parse("de");
                FederationEntityMetadata metadata = new FederationEntityMetadata();

                metadata.setOrganizationName("Organization");
                metadata.setDisplayName("Display name");
                metadata.setDescription("Description");
                metadata.setKeywords(Arrays.asList("keyword", "category"));
                metadata.setContacts(Collections.singletonList("contact@example.com"));
                metadata.setLogoURI(URI.create("https://example.com/logo.png"));
                metadata.setPolicyURI(URI.create("https://example.com/policy"));
                metadata.setInformationURI(URI.create("https://example.com/info"));
                metadata.setOrganizationURI(URI.create("https://example.com"));

                metadata.setOrganizationName("Organisation", de);
                metadata.setDisplayName("Anzeigename", de);
                metadata.setDescription("Beschreibung", de);
                metadata.setKeywords(Arrays.asList("Stichwort", "Kategorie"), de);
                metadata.setContacts(Collections.singletonList("kontakt@example.com"), de);
                metadata.setLogoURI(URI.create("https://example.com/de/logo.png"), de);
                metadata.setPolicyURI(URI.create("https://example.com/de/policy"), de);
                metadata.setInformationURI(URI.create("https://example.com/de/info"), de);
                metadata.setOrganizationURI(URI.create("https://example.com/de"), de);

                JSONObject jsonObject = metadata.toJSONObject();
                assertEquals("Organization", jsonObject.get("organization_name"));
                assertEquals("Display name", jsonObject.get("display_name"));
                assertEquals("Description", jsonObject.get("description"));
                assertEquals(Arrays.asList("keyword", "category"),
                             JSONObjectUtils.getStringList(jsonObject, "keywords"));
                assertEquals(Collections.singletonList("contact@example.com"),
                             JSONObjectUtils.getStringList(jsonObject, "contacts"));
                assertEquals("https://example.com/logo.png", jsonObject.get("logo_uri"));
                assertEquals("https://example.com/policy", jsonObject.get("policy_uri"));
                assertEquals("https://example.com/info", jsonObject.get("information_uri"));
                assertEquals("https://example.com", jsonObject.get("organization_uri"));

                assertEquals("Organisation", jsonObject.get("organization_name#de"));
                assertEquals("Anzeigename", jsonObject.get("display_name#de"));
                assertEquals("Beschreibung", jsonObject.get("description#de"));
                assertEquals(Arrays.asList("Stichwort", "Kategorie"),
                             JSONObjectUtils.getStringList(jsonObject, "keywords#de"));
                assertEquals(Collections.singletonList("kontakt@example.com"),
                             JSONObjectUtils.getStringList(jsonObject, "contacts#de"));
                assertEquals("https://example.com/de/logo.png", jsonObject.get("logo_uri#de"));
                assertEquals("https://example.com/de/policy", jsonObject.get("policy_uri#de"));
                assertEquals("https://example.com/de/info", jsonObject.get("information_uri#de"));
                assertEquals("https://example.com/de", jsonObject.get("organization_uri#de"));

                ReadOnlyFederationEntityMetadata parsed =
                        FederationEntityMetadata.parse(jsonObject);

                assertEquals("Organization", parsed.getOrganizationName());
                assertEquals("Display name", parsed.getDisplayName());
                assertEquals("Description", parsed.getDescription());
                assertEquals(Arrays.asList("keyword", "category"), parsed.getKeywords());
                assertEquals(Collections.singletonList("contact@example.com"), parsed.getContacts());
                assertEquals(URI.create("https://example.com/logo.png"), parsed.getLogoURI());
                assertEquals(URI.create("https://example.com/policy"), parsed.getPolicyURI());
                assertEquals(URI.create("https://example.com/info"), parsed.getInformationURI());
                assertEquals(URI.create("https://example.com"), parsed.getOrganizationURI());

                assertEquals("Organisation", parsed.getOrganizationName(de));
                assertEquals("Anzeigename", parsed.getDisplayName(de));
                assertEquals("Beschreibung", parsed.getDescription(de));
                assertEquals(Arrays.asList("Stichwort", "Kategorie"), parsed.getKeywords(de));
                assertEquals(Collections.singletonList("kontakt@example.com"), parsed.getContacts(de));
                assertEquals(URI.create("https://example.com/de/logo.png"), parsed.getLogoURI(de));
                assertEquals(URI.create("https://example.com/de/policy"), parsed.getPolicyURI(de));
                assertEquals(URI.create("https://example.com/de/info"), parsed.getInformationURI(de));
                assertEquals(URI.create("https://example.com/de"), parsed.getOrganizationURI(de));

                assertEquals(2, parsed.getOrganizationNameEntries().size());
                assertEquals(2, parsed.getDisplayNameEntries().size());
                assertEquals(2, parsed.getDescriptionEntries().size());
                assertEquals(2, parsed.getKeywordsEntries().size());
                assertEquals(2, parsed.getContactsEntries().size());
                assertEquals(2, parsed.getLogoURIEntries().size());
                assertEquals(2, parsed.getPolicyURIEntries().size());
                assertEquals(2, parsed.getInformationURIEntries().size());
                assertEquals(2, parsed.getOrganizationURIEntries().size());

                assertTrue(parsed.getOrganizationNameEntries().containsKey(null));
                assertTrue(parsed.getOrganizationNameEntries().containsKey(de));
                assertTrue(parsed.getCustomFields().isEmpty());
        }
}
