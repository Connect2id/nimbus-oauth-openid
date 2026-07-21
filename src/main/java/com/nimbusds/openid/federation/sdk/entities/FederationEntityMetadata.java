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
        private String organizationName;


        /**
         * The display name.
         */
        private String displayName;


        /**
         * The description.
         */
        private String description;


        /**
         * The keywords.
         */
        private List<String> keywords;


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
         * The information URI.
         */
        private URI informationURI;


        /**
         * The organisation URI.
         */
        private URI organisationURI;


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


        @Override
        public String getOrganizationName() {
                return organizationName;
        }


        /**
         * Sets the entity organisation name. Corresponds to the {@code organization_name} metadata
         * field.
         *
         * @param organizationName The name of the entity owning the entity, {@code null} if not
         *                         specified.
         */
        public void setOrganizationName(final String organizationName) {
                this.organizationName = organizationName;
        }


        @Override
        public String getDisplayName() {
                return displayName;
        }


        /**
         * Sets the entity display name. Corresponds to the {@code display_name} metadata field.
         *
         * @param displayName The display name of the entity, {@code null} if not specified.
         */
        public void setDisplayName(final String displayName) {
                this.displayName = displayName;
        }


        @Override
        public String getDescription() {
                return description;
        }


        /**
         * Sets the entity description. Corresponds to the {@code description} metadata field.
         *
         * @param description The description of the entity, {@code null} if not specified.
         */
        public void setDescription(final String description) {
                this.description = description;
        }


        @Override
        public List<String> getKeywords() {
                return keywords != null ? Collections.unmodifiableList(keywords) : null;
        }


        /**
         * Sets the entity keywords. Corresponds to the {@code keywords} metadata field.
         *
         * @param keywords The keywords, such as tags, categories and labels, {@code null} if not
         *                 specified.
         */
        public void setKeywords(final List<String> keywords) {
                CollectionUtils.ensureNonNullItems(keywords);
                this.keywords = keywords;
        }


        @Override
        public List<String> getContacts() {
                return contacts != null ? Collections.unmodifiableList(contacts) : null;
        }


        /**
         * Sets the entity contacts. Corresponds to the {@code contacts} metadata field.
         *
         * @param contacts The contacts, such as names, e-mail addresses and phone numbers,
         *                 {@code null} if not specified.
         */
        public void setContacts(final List<String> contacts) {
                CollectionUtils.ensureNonNullItems(contacts);
                this.contacts = contacts;
        }


        @Override
        public URI getLogoURI() {
                return logoURI;
        }


        /**
         * Sets the entity logo URI. Corresponds to the {@code logo_uri} metadata field.
         *
         * @param logoURI The logo URI, {@code null} if not specified.
         */
        public void setLogoURI(final URI logoURI) {
                this.logoURI = logoURI;
        }


        @Override
        public URI getInformationURI() {
                return informationURI;
        }


        /**
         * Sets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field.
         *
         * @param informationURI The additional information URI, {@code null} if not specified.
         */
        public void setInformationURI(final URI informationURI) {
                this.informationURI = informationURI;
        }


        @Override
        public URI getPolicyURI() {
                return policyURI;
        }


        /**
         * Sets the entity policy URI. Corresponds to the {@code policy_uri} metadata field.
         *
         * @param policyURI The conditions and policies documentation URI, {@code null} if not
         *                  specified.
         */
        public void setPolicyURI(final URI policyURI) {
                this.policyURI = policyURI;
        }


        @Override
        public URI getOrganizationURI() {
                return organisationURI;
        }


        /**
         * Sets the organisation URI. Corresponds to the {@code organisation_uri} metadata field.
         *
         * @param organizationURI The organisation web page URI, {@code null} if not specified.
         */
        public void setOrganizationURI(final URI organizationURI) {
                this.organisationURI = organizationURI;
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
                if (getOrganizationName() != null) {
                        o.put("organization_name", getOrganizationName());
                }
                if (getDisplayName() != null) {
                        o.put("display_name", getDisplayName());
                }
                if (getDescription() != null) {
                        o.put("description", getDescription());
                }
                if (getKeywords() != null) {
                        o.put("keywords", getKeywords());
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
                if (getInformationURI() != null) {
                        o.put("information_uri", getInformationURI().toString());
                }
                if (getOrganizationURI() != null) {
                        o.put("organization_uri", getOrganizationURI().toString());
                }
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
                        metadata.setOrganizationName(JSONObjectUtils.getString(jsonObject, "organization_name", null));
                        metadata.setDisplayName(JSONObjectUtils.getString(jsonObject, "display_name", null));
                        metadata.setDescription(JSONObjectUtils.getString(jsonObject, "description", null));
                        metadata.setKeywords(JSONObjectUtils.getStringList(jsonObject, "keywords", null));
                        metadata.setContacts(JSONObjectUtils.getStringList(jsonObject, "contacts", null));
                        metadata.setLogoURI(JSONObjectUtils.getURI(jsonObject, "logo_uri", null));
                        metadata.setPolicyURI(JSONObjectUtils.getURI(jsonObject, "policy_uri", null));
                        metadata.setInformationURI(JSONObjectUtils.getURI(jsonObject, "information_uri", null));
                        metadata.setOrganizationURI(JSONObjectUtils.getURI(jsonObject, "organization_uri", null));

                        for (Map.Entry<String, Object> en: jsonObject.entrySet()) {
                                if (!getRegisteredParameterNames().contains(en.getKey())) {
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
