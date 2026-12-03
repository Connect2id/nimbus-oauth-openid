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

package com.nimbusds.oauth2.sdk.util;


import com.nimbusds.oauth2.sdk.ParseException;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.*;


/**
 * JSON array helper methods for parsing and typed retrieval of values.
 */
public final class JSONArrayUtils {


        /**
         * Parses a JSON array.
         * <p>Specific JSON to Java entity mapping (as per JSON Simple):
         * <ul>
         *     <li>JSON numbers mapped to {@code java.lang.Number}.
         *     <li>JSON integer numbers mapped to {@code long}.
         *     <li>JSON fraction numbers mapped to {@code double}.
         * </ul>
         *
         * @param s The JSON array string to parse. Must not be {@code null}.
         *
         * @return The JSON array.
         *
         * @throws ParseException If the string cannot be parsed to a JSON array.
         */
        public static JSONArray parse(final String s)
                throws ParseException {

                Object o = JSONUtils.parseJSON(s);

                if (o instanceof JSONArray) {
                        return (JSONArray)o;
                } else {
                        throw new ParseException("The JSON entity is not an array");
                }
        }


        /**
         * Converts the specified JSON array to a string list.
         *
         * @param jsonArray The JSON array. May be {@code null}.
         *
         * @return The corresponding string list, empty list if the JSON array is {@code null} or
         * empty.
         */
        public static List<String> toStringList(final JSONArray jsonArray) {

                if (CollectionUtils.isEmpty(jsonArray)) {
                        return Collections.emptyList();
                }

                List<String> stringList = new ArrayList<>(jsonArray.size());

                for (Object o: jsonArray) {

                        if (o == null) {
                                continue; // skip
                        }

                        stringList.add(o.toString());
                }

                return stringList;
        }


        /**
         * Converts the specified JSON array to a string set.
         *
         * @param jsonArray The JSON array. May be {@code null}.
         *
         * @return The corresponding string set, empty set if the JSON array is {@code null} or
         * empty.
         */
        public static Set<String> toStringSet(final JSONArray jsonArray) {

                List<String> stringList = toStringList(jsonArray);

                if (stringList.isEmpty()) {
                        return Collections.emptySet();
                }

                return new LinkedHashSet<>(stringList);
        }


        /**
         * Converts the specified JSON array to a URI list.
         *
         * @param jsonArray The JSON array. May be {@code null}.
         *
         * @return The corresponding URI list, empty list if the JSON array is {@code null} or
         * empty.
         *
         * @throws ParseException If a JSON array item couldn't be parsed to a URI.
         */
        public static List<URI> toURIList(final JSONArray jsonArray)
                throws ParseException {

                if (CollectionUtils.isEmpty(jsonArray)) {
                        return Collections.emptyList();
                }

                List<URI> uriList = new ArrayList<>(jsonArray.size());

                for (Object o: jsonArray) {

                        if (o == null) {
                                continue; // skip
                        }

                        try {
                                uriList.add(new URI(o.toString()));
                        } catch (URISyntaxException e) {
                                throw new ParseException("Illegal URI: " + e.getMessage(), e);
                        }
                }

                return uriList;
        }


        /**
         * Converts the specified JSON array to a JSON object list.
         *
         * @param jsonArray The JSON array. May be {@code null}.
         *
         * @return The corresponding JSON object list, empty list if the JSON array is {@code null}
         * or empty.
         *
         * @throws ParseException If a JSON array item couldn't be parsed to a JSON object.
         */
        public static List<JSONObject> toJSONObjectList(final JSONArray jsonArray)
                throws ParseException {

                if (CollectionUtils.isEmpty(jsonArray)) {
                        return Collections.emptyList();
                }

                List<JSONObject> objectList = new ArrayList<>(jsonArray.size());

                int i = -1;
                for (Object o: jsonArray) {

                        i++;

                        if (o == null) {
                                continue; // skip
                        }

                        if (o instanceof JSONObject) {
                                objectList.add((JSONObject)o);
                        } else if (o instanceof Map) {
                                @SuppressWarnings("unchecked")
                                JSONObject jo = new JSONObject((Map<String, ?>)o);
                                objectList.add(jo);
                        } else {
                                throw new ParseException("Invalid JSON object at position " + i);
                        }
                }

                return objectList;
        }


        /**
         * Prevents public instantiation.
         */
        private JSONArrayUtils() {
        }
}
