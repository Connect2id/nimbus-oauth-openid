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


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;

import java.util.LinkedList;
import java.util.List;
import java.util.Objects;


/**
 * Extended subordinate listing success response.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation Extended Subordinate Listing 1.0, section 3.3.
 * </ul>
 */
@Immutable
public class ExtendedSubordinateListingSuccessResponse extends ExtendedSubordinateListingResponse {


        /**
         * The immediate subordinate entities claim name.
         */
        private static final String IMMEDIATE_SUBORDINATE_ENTITIES_CLAIM_NAME = "immediate_subordinate_entities";


        /**
         * The next page pointer claim name.
         */
        private static final String NEXT_CLAIM_NAME = "next";


        /**
         * The immediate subordinate entities.
         */
        private final List<SubordinateRecord> immediateSubordinates;


        /**
         * The opaque pointer to the next page, {@code null} if none.
         */
        private final SubordinateListingPageToken next;


        /**
         * Creates a new extended subordinate listing success response, without a
         * next page pointer.
         *
         * @param immediateSubordinates The immediate subordinate entities. Must
         *                              not be {@code null}.
         */
        public ExtendedSubordinateListingSuccessResponse(final List<SubordinateRecord> immediateSubordinates) {
                this(immediateSubordinates, null);
        }


        /**
         * Creates a new extended subordinate listing success response.
         *
         * @param immediateSubordinates The immediate subordinate entities. Must
         *                              not be {@code null}.
         * @param next                  The opaque pointer to the next page,
         *                              {@code null} if none.
         */
        public ExtendedSubordinateListingSuccessResponse(final List<SubordinateRecord> immediateSubordinates,
                                                         final SubordinateListingPageToken next) {
                this.immediateSubordinates = Objects.requireNonNull(immediateSubordinates);
                this.next = next;
        }


        /**
         * Returns the immediate subordinate entities.
         *
         * @return The immediate subordinate entities.
         */
        public List<SubordinateRecord> getImmediateSubordinates() {
                return immediateSubordinates;
        }


        /**
         * Returns the opaque pointer to the next page.
         *
         * @return The next page pointer, {@code null} if none.
         */
        public SubordinateListingPageToken getNext() {
                return next;
        }


        @Override
        public boolean indicatesSuccess() {
                return true;
        }


        /**
         * Returns a JSON object representation of this response.
         *
         * @return The JSON object.
         */
        public JSONObject toJSONObject() {

                JSONObject o = new JSONObject();
                JSONArray jsonArray = new JSONArray();
                for (SubordinateRecord record: getImmediateSubordinates()) {
                        jsonArray.add(record.toJSONObject());
                }
                o.put(IMMEDIATE_SUBORDINATE_ENTITIES_CLAIM_NAME, jsonArray);
                if (getNext() != null) {
                        o.put(NEXT_CLAIM_NAME, getNext().getValue());
                }
                return o;
        }


        @Override
        public HTTPResponse toHTTPResponse() {
                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                httpResponse.setBody(toJSONObject().toJSONString());
                return httpResponse;
        }


        /**
         * Parses an extended subordinate listing success response from the
         * specified JSON object.
         *
         * @param jsonObject The JSON object. Must not be {@code null}.
         *
         * @return The extended subordinate listing success response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExtendedSubordinateListingSuccessResponse parse(final JSONObject jsonObject)
                throws ParseException {

                JSONArray jsonArray = JSONObjectUtils.getJSONArray(jsonObject, IMMEDIATE_SUBORDINATE_ENTITIES_CLAIM_NAME);

                List<SubordinateRecord> immediateSubordinates = new LinkedList<>();
                for (JSONObject item: JSONArrayUtils.toJSONObjectList(jsonArray)) {
                        immediateSubordinates.add(SubordinateRecord.parse(item));
                }

                String nextValue = JSONObjectUtils.getString(jsonObject, NEXT_CLAIM_NAME, null);
                SubordinateListingPageToken next = nextValue != null ?
                        new SubordinateListingPageToken(nextValue) :
                        null;

                return new ExtendedSubordinateListingSuccessResponse(immediateSubordinates, next);
        }


        /**
         * Parses an extended subordinate listing success response from the
         * specified HTTP response.
         *
         * @param httpResponse The HTTP response. Must not be {@code null}.
         *
         * @return The extended subordinate listing success response.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExtendedSubordinateListingSuccessResponse parse(final HTTPResponse httpResponse)
                throws ParseException {

                httpResponse.ensureStatusCode(HTTPResponse.SC_OK);
                return ExtendedSubordinateListingSuccessResponse.parse(httpResponse.getBodyAsJSONObject());
        }
}
