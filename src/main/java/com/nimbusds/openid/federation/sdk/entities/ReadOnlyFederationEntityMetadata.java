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
         * Gets the federation extended list endpoint. Corresponds to the
         * {@code federation_extended_list_endpoint} metadata field.
         *
         * @return The federation extended list endpoint, {@code null} if not specified.
         */
        URI getExtendedListEndpointURI();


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
         * field, with no language tag.
         *
         * @return The name of the organisation owning the entity, {@code null} if not specified.
         */
        String getOrganizationName();


        /**
         * Gets the entity organisation name. Corresponds to the {@code organization_name} metadata
         * field, with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The name of the organisation owning the entity, {@code null} if not specified.
         */
        String getOrganizationName(LangTag langTag);


        /**
         * Gets the entity organisation name entries. Corresponds to the {@code organization_name}
         * metadata field.
         *
         * @return The organisation name entries, empty map if none.
         */
        Map<LangTag, String> getOrganizationNameEntries();


        /**
         * Gets the entity display name. Corresponds to the {@code display_name} metadata field,
         * with no language tag.
         *
         * @return The display name of the entity, {@code null} if not specified.
         */
        String getDisplayName();


        /**
         * Gets the entity display name. Corresponds to the {@code display_name} metadata field,
         * with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The display name of the entity, {@code null} if not specified.
         */
        String getDisplayName(LangTag langTag);


        /**
         * Gets the entity display name entries. Corresponds to the {@code display_name} metadata
         * field.
         *
         * @return The display name entries, empty map if none.
         */
        Map<LangTag, String> getDisplayNameEntries();


        /**
         * Gets the entity description. Corresponds to the {@code description} metadata field, with
         * no language tag.
         *
         * @return The description of the entity, {@code null} if not specified.
         */
        String getDescription();


        /**
         * Gets the entity description. Corresponds to the {@code description} metadata field, with
         * an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The description of the entity, {@code null} if not specified.
         */
        String getDescription(LangTag langTag);


        /**
         * Gets the entity description entries. Corresponds to the {@code description} metadata
         * field.
         *
         * @return The description entries, empty map if none.
         */
        Map<LangTag, String> getDescriptionEntries();


        /**
         * Gets the entity keywords. Corresponds to the {@code keywords} metadata field, with no
         * language tag.
         *
         * @return The keywords, as an unmodifiable list, {@code null} if not specified.
         */
        List<String> getKeywords();


        /**
         * Gets the entity keywords. Corresponds to the {@code keywords} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The keywords, as an unmodifiable list, {@code null} if not specified.
         */
        List<String> getKeywords(LangTag langTag);


        /**
         * Gets the entity keywords entries. Corresponds to the {@code keywords} metadata field.
         *
         * @return The keyword entries, empty map if none.
         */
        Map<LangTag, List<String>> getKeywordsEntries();


        /**
         * Gets the entity contacts. Corresponds to the {@code contacts} metadata field, with no
         * language tag.
         *
         * @return The contacts, as an unmodifiable list, {@code null} if not specified.
         */
        List<String> getContacts();


        /**
         * Gets the entity contacts. Corresponds to the {@code contacts} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The contacts, as an unmodifiable list, {@code null} if not specified.
         */
        List<String> getContacts(LangTag langTag);


        /**
         * Gets the entity contacts entries. Corresponds to the {@code contacts} metadata field.
         *
         * @return The contact entries, empty map if none.
         */
        Map<LangTag, List<String>> getContactsEntries();


        /**
         * Gets the entity logo URI. Corresponds to the {@code logo_uri} metadata field, with no
         * language tag.
         *
         * @return The logo URI, {@code null} if not specified.
         */
        URI getLogoURI();


        /**
         * Gets the entity logo URI. Corresponds to the {@code logo_uri} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The logo URI, {@code null} if not specified.
         */
        URI getLogoURI(LangTag langTag);


        /**
         * Gets the entity logo URI entries. Corresponds to the {@code logo_uri} metadata field.
         *
         * @return The logo URI entries, empty map if none.
         */
        Map<LangTag, URI> getLogoURIEntries();


        /**
         * Gets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field, with no language tag.
         *
         * @return The additional information URI, {@code null} if not specified.
         */
        URI getInformationURI();


        /**
         * Gets the entity information URI. Corresponds to the {@code information_uri} metadata
         * field, with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The additional information URI, {@code null} if not specified.
         */
        URI getInformationURI(LangTag langTag);


        /**
         * Gets the entity information URI entries. Corresponds to the {@code information_uri}
         * metadata field.
         *
         * @return The information URI entries, empty map if none.
         */
        Map<LangTag, URI> getInformationURIEntries();


        /**
         * Gets the entity policy URI. Corresponds to the {@code policy_uri} metadata field, with no
         * language tag.
         *
         * @return The conditions and policies documentation URI, {@code null} if not specified.
         */
        URI getPolicyURI();


        /**
         * Gets the entity policy URI. Corresponds to the {@code policy_uri} metadata field, with an
         * optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The conditions and policies documentation URI, {@code null} if not specified.
         */
        URI getPolicyURI(LangTag langTag);


        /**
         * Gets the entity policy URI entries. Corresponds to the {@code policy_uri} metadata field.
         *
         * @return The policy URI entries, empty map if none.
         */
        Map<LangTag, URI> getPolicyURIEntries();


        /**
         * Gets the organisation URI. Corresponds to the {@code organization_uri} metadata field,
         * with no language tag.
         *
         * @return The organisation web page URI, {@code null} if not specified.
         */
        URI getOrganizationURI();


        /**
         * Gets the organisation URI. Corresponds to the {@code organization_uri} metadata field,
         * with an optional language tag.
         *
         * @param langTag The language tag of the entry, {@code null} to get the non-tagged entry.
         *
         * @return The organisation web page URI, {@code null} if not specified.
         */
        URI getOrganizationURI(LangTag langTag);


        /**
         * Gets the organisation URI entries. Corresponds to the {@code organization_uri} metadata
         * field.
         *
         * @return The organisation URI entries, empty map if none.
         */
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
