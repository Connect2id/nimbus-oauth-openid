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
import com.nimbusds.langtag.LangTagUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JOSEUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;


/**
 * OpenID Federation entity metadata.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 5.1.1.
 * </ul>
 */
public class FederationEntityMetadata implements ReadOnlyFederationEntityMetadata {


        /**
         * The registered parameter names.
         */
        private static final Set<String> REGISTERED_PARAMETER_NAMES;


        static {
                Set<String> p = new HashSet<>();

                p.add("federation_fetch_endpoint");
                p.add("federation_list_endpoint");
                p.add("federation_resolve_endpoint");
                p.add("federation_trust_mark_status_endpoint");
                p.add("federation_trust_mark_list_endpoint");
                p.add("federation_trust_mark_endpoint");
                p.add("federation_historical_keys_endpoint");
                p.add("endpoint_auth_signing_alg_values_supported");

                // common informational parameters
                p.add("organization_name");
                p.add("display_name");
                p.add("description");
                p.add("keywords");
                p.add("contacts");
                p.add("logo_uri");
                p.add("policy_uri");
                p.add("information_uri");
                p.add("organization_uri");

                REGISTERED_PARAMETER_NAMES = Collections.unmodifiableSet(p);
        }


        /**
         * Gets the registered (standard) federation entity metadata parameter names.
         *
         * @return The registered parameter names, as an unmodifiable set.
         */
        public static Set<String> getRegisteredParameterNames() {

                return REGISTERED_PARAMETER_NAMES;
        }


        // endpoints


        /**
         * The federation fetch endpoint.
         */
        private URI fetchEndpoint;


        /**
         * The federation list endpoint.
         */
        private URI listEndpoint;


        /**
         * The federation resolve endpoint.
         */
        private URI resolveEndpoint;


        /**
         * The federation trust mark status endpoint.
         */
        private URI trustMarkStatusEndpoint;


        /**
         * The federation trust mark list endpoint.
         */
        private URI trustMarkListEndpoint;


        /**
         * The federation trust mark endpoint.
         */
        private URI trustMarkEndpoint;


        /**
         * The federation historical keys endpoint.
         */
        private URI historicalKeysEndpoint;


        /**
         * The supported JWS algorithms for {@code private_key_jwt} authentication at the federation
         * endpoints.
         */
        private List<JWSAlgorithm> authJWSAlgs;

        // informational


        /**
         * The organisation name.
         */
        private final Map<LangTag, String> organizationNameEntries;


        /**
         * The display name.
         */
        private final Map<LangTag, String> displayNameEntries;


        /**
         * The description.
         */
        private final Map<LangTag, String> descriptionEntries;


        /**
         * The keywords.
         */
        private final Map<LangTag, List<String>> keywordsEntries;


        /**
         * The contacts.
         */
        private final Map<LangTag, List<String>> contactsEntries;


        /**
         * The logo URI.
         */
        private final Map<LangTag, URI> logoURIEntries;


        /**
         * The policy URI.
         */
        private final Map<LangTag, URI> policyURIEntries;


        /**
         * The information URI.
         */
        private final Map<LangTag, URI> informationURIEntries;


        /**
         * The organisation URI.
         */
        private final Map<LangTag, URI> organizationURIEntries;


        /**
         * The custom metadata fields.
         */
        private JSONObject customFields;


        /**
         * Creates a new federation entity metadata.
         */
        public FederationEntityMetadata() {
                organizationNameEntries = new HashMap<>();
                displayNameEntries = new HashMap<>();
                descriptionEntries = new HashMap<>();
                keywordsEntries = new HashMap<>();
                contactsEntries = new HashMap<>();
                logoURIEntries = new HashMap<>();
                policyURIEntries = new HashMap<>();
                informationURIEntries = new HashMap<>();
                organizationURIEntries = new HashMap<>();
                customFields = new JSONObject();
        }


        @Override
        public URI getFetchEndpointURI() {
                return fetchEndpoint;
        }


        /**
         * Sets the federation fetch endpoint. Corresponds to the {@code federation_fetch_endpoint}
         * metadata field.
         *
         * @param fetchEndpoint The federation fetch endpoint, {@code null} if not specified.
         */
        public void setFetchEndpointURI(final URI fetchEndpoint) {
                this.fetchEndpoint = fetchEndpoint;
        }


        @Override
        public URI getListEndpointURI() {
                return listEndpoint;
        }


        /**
         * Sets the federation list endpoint. Corresponds to the {@code federation_list_endpoint}
         * metadata field.
         *
         * @param listEndpoint The federation list endpoint, {@code null} if not specified.
         */
        public void setListEndpointURI(final URI listEndpoint) {
                this.listEndpoint = listEndpoint;
        }


        @Override
        public URI getResolveEndpointURI() {
                return resolveEndpoint;
        }


        /**
         * Sets the federation resolve endpoint. Corresponds to the
         * {@code federation_resolve_endpoint} metadata field.
         *
         * @param resolveEndpoint The federation resolve endpoint, {@code null} if not specified.
         */
        public void setResolveEndpointURI(final URI resolveEndpoint) {
                this.resolveEndpoint = resolveEndpoint;
        }


        @Override
        public URI getTrustMarkStatusEndpointURI() {
                return trustMarkStatusEndpoint;
        }


        /**
         * Sets the federation trust mark status endpoint. Corresponds to the
         * {@code federation_trust_mark_status_endpoint} metadata field.
         *
         * @param trustMarkStatusEndpoint The federation trust mark status endpoint, {@code null} if
         *                                not specified.
         */
        public void setTrustMarkStatusEndpointURI(final URI trustMarkStatusEndpoint) {
                this.trustMarkStatusEndpoint = trustMarkStatusEndpoint;
        }


        @Override
        public URI getTrustMarkListEndpointURI() {
                return trustMarkListEndpoint;
        }


        /**
         * Sets the federation trust mark list endpoint. Corresponds to the
         * {@code federation_trust_mark_list_endpoint} metadata field.
         *
         * @param trustMarkListEndpoint The federation trust mark list endpoint, {@code null} if not
         *                              specified.
         */
        public void setTrustMarkListEndpointURI(final URI trustMarkListEndpoint) {
                this.trustMarkListEndpoint = trustMarkListEndpoint;
        }


        @Override
        public URI getTrustMarkEndpointURI() {
                return trustMarkEndpoint;
        }


        /**
         * Sets the federation trust mark endpoint. Corresponds to the
         * {@code federation_trust_mark_endpoint} metadata field.
         *
         * @param trustMarkEndpoint The federation trust mark list endpoint, {@code null} if not
         *                          specified.
         */
        public void setTrustMarkEndpointURI(final URI trustMarkEndpoint) {
                this.trustMarkEndpoint = trustMarkEndpoint;
        }


        @Override
        public URI getHistoricalKeysEndpointURI() {
                return historicalKeysEndpoint;
        }


        /**
         * Sets the federation historical keys endpoint. Corresponds to the
         * {@code federation_historical_keys_endpoint} metadata field.
         *
         * @param historicalKeysEndpoint The federation historical keys endpoint, {@code null} if
         *                               not specified.
         */
        public void setHistoricalKeysEndpointURI(final URI historicalKeysEndpoint) {
                this.historicalKeysEndpoint = historicalKeysEndpoint;
        }


        @Override
        public List<JWSAlgorithm> getAuthJWSAlgs() {
                return authJWSAlgs != null ? Collections.unmodifiableList(authJWSAlgs) : null;
        }


        /**
         * Sets the supported JWS algorithms for {@code private_key_jwt} authentication at the
         * federation endpoints. Corresponds to the
         * {@code endpoint_auth_signing_alg_values_supported} metadata field.
         *
         * @param authJWSAlgs The supported JWS algorithms, {@code null} if not specified.
         */
        public void setAuthJWSAlgs(final List<JWSAlgorithm> authJWSAlgs) {
                CollectionUtils.ensureNonNullItems(authJWSAlgs);
                JOSEUtils.ensureNoNoneJWSAlg(authJWSAlgs);
                this.authJWSAlgs = authJWSAlgs;
        }


        /**
         * Gets the entity organisation name. Corresponds to the {@code organization_name} metadata
         * field, with no language tag.
         *
         * @return The name of the organisation owning the entity, {@code null} if not specified.
         */
        @Override
        public String getOrganizationName() {

                return getOrganizationName(null);
        }


        /**
         * Gets the entity organisation name. Corresponds to the {@code organization_name} metadata
         * field, with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The name of the organisation owning the entity, {@code null} if not specified.
         */
        @Override
        public String getOrganizationName(final LangTag langTag) {

                return organizationNameEntries.get(langTag);
        }


        /**
         * Gets the entity organisation name entries. Corresponds to the {@code organization_name}
         * metadata field.
         *
         * @return The entity organisation name entries, empty map if none.
         */
        @Override
        public Map<LangTag, String> getOrganizationNameEntries() {

                return organizationNameEntries;
        }


        /**
         * Sets the entity organisation name. Corresponds to the {@code organization_name} metadata
         * field, with no language tag.
         *
         * @param organizationName The name of the organisation owning the entity, {@code null} if
         *                         not specified.
         */
        public void setOrganizationName(final String organizationName) {

                setOrganizationName(organizationName, null);
        }


        /**
         * Sets the entity organisation name. Corresponds to the {@code organization_name} metadata
         * field, with an optional language tag.
         *
         * @param organizationName The name of the organisation owning the entity. Must not be
         *                         {@code null}.
         * @param langTag          The language tag, {@code null} if not specified.
         */
        public void setOrganizationName(final String organizationName, final LangTag langTag) {

                organizationNameEntries.put(langTag, organizationName);
        }


        /**
         * Gets the entity display name. Corresponds to the {@code display_name} metadata field,
         * with no language tag.
         *
         * @return The display name of the entity, {@code null} if not specified.
         */
        @Override
        public String getDisplayName() {

                return getDisplayName(null);
        }


        /**
         * Gets the entity display name. Corresponds to the {@code display_name} metadata field,
         * with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The display name of the entity, {@code null} if not specified.
         */
        @Override
        public String getDisplayName(final LangTag langTag) {

                return displayNameEntries.get(langTag);
        }


        /**
         * Gets the entity display name entries. Corresponds to the {@code display_name} metadata
         * field.
         *
         * @return The entity display name entries, empty map if none.
         */
        @Override
        public Map<LangTag, String> getDisplayNameEntries() {

                return displayNameEntries;
        }


        /**
         * Sets the entity display name. Corresponds to the {@code display_name} metadata field,
         * with no language tag.
         *
         * @param displayName The display name of the entity, {@code null} if not specified.
         */
        public void setDisplayName(final String displayName) {

                setDisplayName(displayName, null);
        }


        /**
         * Sets the entity display name. Corresponds to the {@code display_name} metadata field,
         * with an optional language tag.
         *
         * @param displayName The display name of the entity. Must not be {@code null}.
         * @param langTag      The language tag, {@code null} if not specified.
         */
        public void setDisplayName(final String displayName, final LangTag langTag) {

                displayNameEntries.put(langTag, displayName);
        }


        /**
         * Gets the entity description. Corresponds to the {@code description} metadata field, with
         * no language tag.
         *
         * @return The description of the entity, {@code null} if not specified.
         */
        @Override
        public String getDescription() {

                return getDescription(null);
        }


        /**
         * Gets the entity description. Corresponds to the {@code description} metadata field, with
         * an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The description of the entity, {@code null} if not specified.
         */
        @Override
        public String getDescription(final LangTag langTag) {

                return descriptionEntries.get(langTag);
        }


        /**
         * Gets the entity description entries. Corresponds to the {@code description} metadata
         * field.
         *
         * @return The entity description entries, empty map if none.
         */
        @Override
        public Map<LangTag, String> getDescriptionEntries() {

                return descriptionEntries;
        }


        /**
         * Sets the entity description. Corresponds to the {@code description} metadata field, with
         * no language tag.
         *
         * @param description The description of the entity, {@code null} if not specified.
         */
        public void setDescription(final String description) {

                setDescription(description, null);
        }


        /**
         * Sets the entity description. Corresponds to the {@code description} metadata field, with
         * an optional language tag.
         *
         * @param description The description of the entity. Must not be {@code null}.
         * @param langTag      The language tag, {@code null} if not specified.
         */
        public void setDescription(final String description, final LangTag langTag) {

                descriptionEntries.put(langTag, description);
        }


        /**
         * Gets the entity keywords. Corresponds to the {@code keywords} metadata field, with no
         * language tag.
         *
         * @return The keywords, {@code null} if not specified.
         */
        @Override
        public List<String> getKeywords() {

                return getKeywords(null);
        }


        /**
         * Gets the entity keywords. Corresponds to the {@code keywords} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The keywords, {@code null} if not specified.
         */
        @Override
        public List<String> getKeywords(final LangTag langTag) {

                List<String> value = keywordsEntries.get(langTag);
                return value != null ? Collections.unmodifiableList(value) : null;
        }


        /**
         * Gets the entity keywords entries. Corresponds to the {@code keywords} metadata field.
         *
         * @return The entity keywords entries, empty map if none.
         */
        @Override
        public Map<LangTag, List<String>> getKeywordsEntries() {

                return keywordsEntries;
        }


        /**
         * Sets the entity keywords. Corresponds to the {@code keywords} metadata field, with no
         * language tag.
         *
         * @param keywords The keywords, {@code null} if not specified.
         */
        public void setKeywords(final List<String> keywords) {

                setKeywords(keywords, null);
        }


        /**
         * Sets the entity keywords. Corresponds to the {@code keywords} metadata field, with an
         * optional language tag.
         *
         * @param keywords The keywords. Must not be {@code null}.
         * @param langTag   The language tag, {@code null} if not specified.
         */
        public void setKeywords(final List<String> keywords, final LangTag langTag) {

                CollectionUtils.ensureNonNullItems(keywords);
                keywordsEntries.put(langTag, keywords);
        }


        /**
         * Gets the entity contacts. Corresponds to the {@code contacts} metadata field, with no
         * language tag.
         *
         * @return The contacts, {@code null} if not specified.
         */
        @Override
        public List<String> getContacts() {

                return getContacts(null);
        }


        /**
         * Gets the entity contacts. Corresponds to the {@code contacts} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The contacts, {@code null} if not specified.
         */
        @Override
        public List<String> getContacts(final LangTag langTag) {

                List<String> value = contactsEntries.get(langTag);
                return value != null ? Collections.unmodifiableList(value) : null;
        }


        /**
         * Gets the entity contacts entries. Corresponds to the {@code contacts} metadata field.
         *
         * @return The entity contacts entries, empty map if none.
         */
        @Override
        public Map<LangTag, List<String>> getContactsEntries() {

                return contactsEntries;
        }


        /**
         * Sets the entity contacts. Corresponds to the {@code contacts} metadata field, with no
         * language tag.
         *
         * @param contacts The contacts, {@code null} if not specified.
         */
        public void setContacts(final List<String> contacts) {

                setContacts(contacts, null);
        }


        /**
         * Sets the entity contacts. Corresponds to the {@code contacts} metadata field, with an
         * optional language tag.
         *
         * @param contacts The contacts. Must not be {@code null}.
         * @param langTag   The language tag, {@code null} if not specified.
         */
        public void setContacts(final List<String> contacts, final LangTag langTag) {

                CollectionUtils.ensureNonNullItems(contacts);
                contactsEntries.put(langTag, contacts);
        }


        /**
         * Gets the entity logo URI. Corresponds to the {@code logo_uri} metadata field, with no
         * language tag.
         *
         * @return The logo URI, {@code null} if not specified.
         */
        @Override
        public URI getLogoURI() {

                return getLogoURI(null);
        }


        /**
         * Gets the entity logo URI. Corresponds to the {@code logo_uri} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The logo URI, {@code null} if not specified.
         */
        @Override
        public URI getLogoURI(final LangTag langTag) {

                return logoURIEntries.get(langTag);
        }


        /**
         * Gets the entity logo URI entries. Corresponds to the {@code logo_uri} metadata field.
         *
         * @return The entity logo URI entries, empty map if none.
         */
        @Override
        public Map<LangTag, URI> getLogoURIEntries() {

                return logoURIEntries;
        }


        /**
         * Sets the entity logo URI. Corresponds to the {@code logo_uri} metadata field, with no
         * language tag.
         *
         * @param logoURI The logo URI, {@code null} if not specified.
         */
        public void setLogoURI(final URI logoURI) {

                setLogoURI(logoURI, null);
        }


        /**
         * Sets the entity logo URI. Corresponds to the {@code logo_uri} metadata field, with an
         * optional language tag.
         *
         * @param logoURI The logo URI. Must not be {@code null}.
         * @param langTag  The language tag, {@code null} if not specified.
         */
        public void setLogoURI(final URI logoURI, final LangTag langTag) {

                logoURIEntries.put(langTag, logoURI);
        }


        /**
         * Gets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field, with no language tag.
         *
         * @return The additional information URI, {@code null} if not specified.
         */
        @Override
        public URI getInformationURI() {

                return getInformationURI(null);
        }


        /**
         * Gets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field, with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The additional information URI, {@code null} if not specified.
         */
        @Override
        public URI getInformationURI(final LangTag langTag) {

                return informationURIEntries.get(langTag);
        }


        /**
         * Gets the entity information URI entries. Corresponds to the {@code information_uri}
         * metadata field.
         *
         * @return The entity information URI entries, empty map if none.
         */
        @Override
        public Map<LangTag, URI> getInformationURIEntries() {

                return informationURIEntries;
        }


        /**
         * Sets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field, with no language tag.
         *
         * @param informationURI The additional information URI, {@code null} if not specified.
         */
        public void setInformationURI(final URI informationURI) {

                setInformationURI(informationURI, null);
        }


        /**
         * Sets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field, with an optional language tag.
         *
         * @param informationURI The additional information URI. Must not be {@code null}.
         * @param langTag         The language tag, {@code null} if not specified.
         */
        public void setInformationURI(final URI informationURI, final LangTag langTag) {

                informationURIEntries.put(langTag, informationURI);
        }


        /**
         * Gets the entity policy URI. Corresponds to the {@code policy_uri} metadata field, with no
         * language tag.
         *
         * @return The conditions and policies documentation URI, {@code null} if not specified.
         */
        @Override
        public URI getPolicyURI() {

                return getPolicyURI(null);
        }


        /**
         * Gets the entity policy URI. Corresponds to the {@code policy_uri} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The conditions and policies documentation URI, {@code null} if not specified.
         */
        @Override
        public URI getPolicyURI(final LangTag langTag) {

                return policyURIEntries.get(langTag);
        }


        /**
         * Gets the entity policy URI entries. Corresponds to the {@code policy_uri} metadata field.
         *
         * @return The entity policy URI entries, empty map if none.
         */
        @Override
        public Map<LangTag, URI> getPolicyURIEntries() {

                return policyURIEntries;
        }


        /**
         * Sets the entity policy URI. Corresponds to the {@code policy_uri} metadata field, with no
         * language tag.
         *
         * @param policyURI The conditions and policies documentation URI, {@code null} if not
         *                  specified.
         */
        public void setPolicyURI(final URI policyURI) {

                setPolicyURI(policyURI, null);
        }


        /**
         * Sets the entity policy URI. Corresponds to the {@code policy_uri} metadata field, with an
         * optional language tag.
         *
         * @param policyURI The conditions and policies documentation URI. Must not be {@code null}.
         * @param langTag    The language tag, {@code null} if not specified.
         */
        public void setPolicyURI(final URI policyURI, final LangTag langTag) {

                policyURIEntries.put(langTag, policyURI);
        }


        /**
         * Gets the organisation URI. Corresponds to the {@code organization_uri} metadata field,
         * with no language tag.
         *
         * @return The organisation web page URI, {@code null} if not specified.
         */
        @Override
        public URI getOrganizationURI() {

                return getOrganizationURI(null);
        }


        /**
         * Gets the organisation URI. Corresponds to the {@code organization_uri} metadata field,
         * with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The organisation web page URI, {@code null} if not specified.
         */
        @Override
        public URI getOrganizationURI(final LangTag langTag) {

                return organizationURIEntries.get(langTag);
        }


        /**
         * Gets the organisation URI entries. Corresponds to the {@code organization_uri} metadata
         * field.
         *
         * @return The organisation URI entries, empty map if none.
         */
        @Override
        public Map<LangTag, URI> getOrganizationURIEntries() {

                return organizationURIEntries;
        }


        /**
         * Sets the organisation URI. Corresponds to the {@code organization_uri} metadata field,
         * with no language tag.
         *
         * @param organizationURI The organisation web page URI, {@code null} if not specified.
         */
        public void setOrganizationURI(final URI organizationURI) {

                setOrganizationURI(organizationURI, null);
        }


        /**
         * Sets the organisation URI. Corresponds to the {@code organization_uri} metadata field,
         * with an optional language tag.
         *
         * @param organizationURI The organisation web page URI. Must not be {@code null}.
         * @param langTag          The language tag, {@code null} if not specified.
         */
        public void setOrganizationURI(final URI organizationURI, final LangTag langTag) {

                organizationURIEntries.put(langTag, organizationURI);
        }


        @Override
        public Object getCustomField(final String name) {

                return customFields.get(name);
        }


        @Override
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
         * @param customFields The custom metadata fields, as a JSON object, empty object if none.
         *                     Must not be {@code null}.
         */
        public void setCustomFields(final JSONObject customFields) {

                if (customFields == null) {
                        throw new IllegalArgumentException("The custom fields JSON object must not be null");
                }

                this.customFields = customFields;
        }


        /**
         * Puts the specified language-tagged entries into a JSON object.
         *
         * @param jsonObject    The JSON object. Must not be {@code null}.
         * @param parameterName The metadata parameter name. Must not be {@code null}.
         * @param entries       The language-tagged entries. Must not be {@code null}.
         */
        private static void putLangTaggedEntries(final JSONObject jsonObject,
                                                 final String parameterName,
                                                 final Map<LangTag, ?> entries) {

                for (Map.Entry<LangTag, ?> entry: entries.entrySet()) {
                        Object value = entry.getValue();
                        if (value == null) {
                                continue;
                        }
                        if (value instanceof URI) {
                                value = value.toString();
                        }
                        LangTag langTag = entry.getKey();
                        jsonObject.put(
                                langTag == null ? parameterName : parameterName + "#" + langTag,
                                value);
                }
        }


        /**
         * Returns the metadata parameter name with an optional language tag.
         *
         * @param parameterName The metadata parameter name. Must not be {@code null}.
         * @param langTag       The language tag, {@code null} if not specified.
         *
         * @return The metadata parameter name.
         */
        private static String getParameterName(final String parameterName, final LangTag langTag) {
                return langTag == null ? parameterName : parameterName + "#" + langTag;
        }


        /**
         * Returns whether the specified metadata parameter name is registered, including
         * language-tagged variants of the informational metadata parameters.
         *
         * @param name The metadata parameter name. Must not be {@code null}.
         *
         * @return {@code true} if registered, else {@code false}.
         */
        private static boolean isRegisteredParameterName(final String name) {
                if (getRegisteredParameterNames().contains(name)) {
                        return true;
                }
                for (String parameterName: Arrays.asList(
                        "organization_name", "display_name", "description", "keywords", "contacts",
                        "logo_uri", "policy_uri", "information_uri", "organization_uri")) {
                        if (name.startsWith(parameterName + "#")) {
                                return true;
                        }
                }
                return false;
        }


        @Override
        public JSONObject toJSONObject() {

                JSONObject o = new JSONObject(customFields);

                if (getFetchEndpointURI() != null) {
                        o.put("federation_fetch_endpoint", getFetchEndpointURI().toString());
                }
                if (getListEndpointURI() != null) {
                        o.put("federation_list_endpoint", getListEndpointURI().toString());
                }
                if (getResolveEndpointURI() != null) {
                        o.put("federation_resolve_endpoint", getResolveEndpointURI().toString());
                }
                if (getTrustMarkStatusEndpointURI() != null) {
                        o.put("federation_trust_mark_status_endpoint", getTrustMarkStatusEndpointURI().toString());
                }
                if (getTrustMarkListEndpointURI() != null) {
                        o.put("federation_trust_mark_list_endpoint", getTrustMarkListEndpointURI().toString());
                }
                if (getTrustMarkEndpointURI() != null) {
                        o.put("federation_trust_mark_endpoint", getTrustMarkEndpointURI().toString());
                }
                if (getHistoricalKeysEndpointURI() != null) {
                        o.put("federation_historical_keys_endpoint", getHistoricalKeysEndpointURI().toString());
                }
                if (getAuthJWSAlgs() != null) {
                        o.put("endpoint_auth_signing_alg_values_supported", JOSEUtils.toStringList(getAuthJWSAlgs()));
                }
                putLangTaggedEntries(o, "organization_name", getOrganizationNameEntries());
                putLangTaggedEntries(o, "display_name", getDisplayNameEntries());
                putLangTaggedEntries(o, "description", getDescriptionEntries());
                putLangTaggedEntries(o, "keywords", getKeywordsEntries());
                putLangTaggedEntries(o, "contacts", getContactsEntries());
                putLangTaggedEntries(o, "logo_uri", getLogoURIEntries());
                putLangTaggedEntries(o, "policy_uri", getPolicyURIEntries());
                putLangTaggedEntries(o, "information_uri", getInformationURIEntries());
                putLangTaggedEntries(o, "organization_uri", getOrganizationURIEntries());
                return o;
        }


        @Override
        public String toString() {
                return toJSONObject().toJSONString();
        }


        /**
         * Parses a federation entity metadata from the specified a JSON object.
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

                try {
                        metadata.setFetchEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_fetch_endpoint", null));
                        metadata.setListEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_list_endpoint", null));
                        metadata.setResolveEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_resolve_endpoint", null));
                        metadata.setTrustMarkStatusEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_trust_mark_status_endpoint", null));
                        metadata.setTrustMarkListEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_trust_mark_list_endpoint", null));
                        metadata.setTrustMarkEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_trust_mark_endpoint", null));
                        metadata.setHistoricalKeysEndpointURI(JSONObjectUtils.getURI(jsonObject, "federation_historical_keys_endpoint", null));
                        metadata.setAuthJWSAlgs(JSONObjectUtils.getJWSAlgList(jsonObject, "endpoint_auth_signing_alg_values_supported", false, null));
                        Map<LangTag, Object> matches =
                                LangTagUtils.find("organization_name", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setOrganizationName(JSONObjectUtils.getString(
                                        jsonObject, getParameterName("organization_name", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("display_name", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setDisplayName(JSONObjectUtils.getString(
                                        jsonObject, getParameterName("display_name", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("description", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setDescription(JSONObjectUtils.getString(
                                        jsonObject, getParameterName("description", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("keywords", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setKeywords(JSONObjectUtils.getStringList(
                                        jsonObject, getParameterName("keywords", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("contacts", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setContacts(JSONObjectUtils.getStringList(
                                        jsonObject, getParameterName("contacts", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("logo_uri", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setLogoURI(JSONObjectUtils.getURI(
                                        jsonObject, getParameterName("logo_uri", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("policy_uri", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setPolicyURI(JSONObjectUtils.getURI(
                                        jsonObject, getParameterName("policy_uri", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("information_uri", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setInformationURI(JSONObjectUtils.getURI(
                                        jsonObject, getParameterName("information_uri", langTag), null), langTag);
                        }

                        matches = LangTagUtils.find("organization_uri", jsonObject);
                        for (LangTag langTag: matches.keySet()) {
                                metadata.setOrganizationURI(JSONObjectUtils.getURI(
                                        jsonObject, getParameterName("organization_uri", langTag), null), langTag);
                        }

                        for (Map.Entry<String, Object> en: jsonObject.entrySet()) {
                                if (!isRegisteredParameterName(en.getKey())) {
                                        metadata.setCustomField(en.getKey(), en.getValue());
                                }
                        }
                } catch (Exception e) {
                        throw new ParseException("Invalid federation entity metadata: " + e.getMessage(), e);
                }

                return metadata;
        }


        /**
         * Parses a federation entity metadata from the specified JSON object string.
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
