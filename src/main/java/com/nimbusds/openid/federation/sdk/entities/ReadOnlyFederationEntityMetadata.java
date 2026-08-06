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

package com.nimbusds.openid.federation.sdk.entities;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.langtag.LangTag;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.List;
import java.util.Map;


/**
 * Read-only OpenID Federation entity metadata.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 5.1.1.
 * </ul>
 */
public interface ReadOnlyFederationEntityMetadata {


        /**
         * Gets the federation fetch endpoint. Corresponds to the {@code federation_fetch_endpoint}
         * metadata field.
         *
         * @return The federation fetch endpoint, {@code null} if not specified.
         */
        URI getFetchEndpointURI();


        /**
         * Gets the federation list endpoint. Corresponds to the {@code federation_list_endpoint}
         * metadata field.
         *
         * @return The federation list endpoint, {@code null} if not specified.
         */
        URI getListEndpointURI();


        /**
         * Gets the federation resolve endpoint. Corresponds to the
         * {@code federation_resolve_endpoint} metadata field.
         *
         * @return The federation resolve endpoint, {@code null} if not specified.
         */
        URI getResolveEndpointURI();


        /**
         * Gets the federation trust mark status endpoint. Corresponds to the
         * {@code federation_trust_mark_status_endpoint} metadata field.
         *
         * @return The federation trust mark status endpoint, {@code null} if not specified.
         */
        URI getTrustMarkStatusEndpointURI();


        /**
         * Gets the federation trust mark list endpoint. Corresponds to the
         * {@code federation_trust_mark_list_endpoint} metadata field.
         *
         * @return The federation trust mark list endpoint, {@code null} if not specified.
         */
        URI getTrustMarkListEndpointURI();


        /**
         * Gets the federation trust mark endpoint. Corresponds to the
         * {@code federation_trust_mark_endpoint} metadata field.
         *
         * @return The federation trust mark endpoint, {@code null} if not specified.
         */
        URI getTrustMarkEndpointURI();


        /**
         * Gets the federation historical keys endpoint. Corresponds to the
         * {@code federation_historical_keys_endpoint} metadata field.
         *
         * @return The federation trust mark endpoint, {@code null} if not specified.
         */
        URI getHistoricalKeysEndpointURI();


        /**
         * Gets the supported JWS algorithms for {@code private_key_jwt} authentication at the
         * federation endpoints. Corresponds to the
         * {@code endpoint_auth_signing_alg_values_supported} metadata field.
         *
         * @return The supported JWS algorithms, as an unmodifiable list, {@code null} if not
         * specified.
         */
        List<JWSAlgorithm> getAuthJWSAlgs();


        /**
         * Gets the entity organisation name. Corresponds to the {@code organization_name} metadata
         * field.
         *
         * @return The name of the entity owning the entity, {@code null} if not specified.
         */
        String getOrganizationName();


        /** Gets the entity organisation name with an optional language tag. */
        String getOrganizationName(LangTag langTag);


        /** Gets all entity organisation name entries. */
        Map<LangTag, String> getOrganizationNameEntries();


        /**
         * Gets the entity display name. Corresponds to the {@code display_name} metadata field.
         *
         * @return The display name of the entity, {@code null} if not specified.
         */
        String getDisplayName();


        /** Gets the entity display name with an optional language tag. */
        String getDisplayName(LangTag langTag);


        /** Gets all entity display name entries. */
        Map<LangTag, String> getDisplayNameEntries();


        /**
         * Gets the entity description. Corresponds to the {@code description} metadata field.
         *
         * @return The description of the entity, {@code null} if not specified.
         */
        String getDescription();


        /** Gets the entity description with an optional language tag. */
        String getDescription(LangTag langTag);


        /** Gets all entity description entries. */
        Map<LangTag, String> getDescriptionEntries();


        /**
         * Gets the entity keywords. Corresponds to the {@code keywords} metadata field.
         *
         * @return The keywords, such as tags, categories and labels, as an unmodifiable list,
         * {@code null} if not specified.
         */
        List<String> getKeywords();


        /** Gets the entity keywords with an optional language tag. */
        List<String> getKeywords(LangTag langTag);


        /** Gets all entity keyword entries. */
        Map<LangTag, List<String>> getKeywordsEntries();


        /**
         * Gets the entity contacts. Corresponds to the {@code contacts} metadata field.
         *
         * @return The contacts, such as names, e-mail addresses and phone numbers, as an
         * unmodifiable list, {@code null} if not specified.
         */
        List<String> getContacts();


        /** Gets the entity contacts with an optional language tag. */
        List<String> getContacts(LangTag langTag);


        /** Gets all entity contact entries. */
        Map<LangTag, List<String>> getContactsEntries();


        /**
         * Gets the entity logo URI. Corresponds to the {@code logo_uri} metadata field.
         *
         * @return The logo URI, {@code null} if not specified.
         */
        URI getLogoURI();


        /** Gets the entity logo URI with an optional language tag. */
        URI getLogoURI(LangTag langTag);


        /** Gets all entity logo URI entries. */
        Map<LangTag, URI> getLogoURIEntries();


        /**
         * Gets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field.
         *
         * @return The additional information URI, {@code null} if not specified.
         */
        URI getInformationURI();


        /** Gets the entity information URI with an optional language tag. */
        URI getInformationURI(LangTag langTag);


        /** Gets all entity information URI entries. */
        Map<LangTag, URI> getInformationURIEntries();


        /**
         * Gets the entity policy URI. Corresponds to the {@code policy_uri} metadata field.
         *
         * @return The conditions and policies documentation URI, {@code null} if not specified.
         */
        URI getPolicyURI();


        /** Gets the entity policy URI with an optional language tag. */
        URI getPolicyURI(LangTag langTag);


        /** Gets all entity policy URI entries. */
        Map<LangTag, URI> getPolicyURIEntries();


        /**
         * Gets the organisation URI. Corresponds to the {@code organization_uri} metadata field.
         *
         * @return The organisation web page URI, {@code null} if not specified.
         */
        URI getOrganizationURI();


        /** Gets the organisation URI with an optional language tag. */
        URI getOrganizationURI(LangTag langTag);


        /** Gets all organisation URI entries. */
        Map<LangTag, URI> getOrganizationURIEntries();


        /**
         * Gets the specified custom metadata field.
         *
         * @param name The field name. Must not be {@code null}.
         *
         * @return The field value, typically serialisable to a JSON entity, {@code null} if none.
         */
        Object getCustomField(String name);


        /**
         * Gets the custom metadata fields.
         *
         * @return The custom metadata fields, as a JSON object, empty object if none.
         */
        JSONObject getCustomFields();


        /**
         * Returns a JSON object representation of this federation entity metadata.
         *
         * @return The JSON object.
         */
        JSONObject toJSONObject();
}
