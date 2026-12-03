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

package com.nimbusds.oauth2.sdk.util;


import com.nimbusds.oauth2.sdk.ParseException;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class JSONArrayUtilsTest {


        @Test
        void jsonArrayParse()
                throws Exception {

                String s = "[\"apples\", \"pears\"]";

                JSONArray a = JSONArrayUtils.parse(s);
                assertEquals("apples", a.get(0));
                assertEquals("pears", a.get(1));
                assertEquals(2, a.size());
        }


        @Test
        void parseWithTrailingWhiteSpace()
                throws Exception {

                assertEquals(0, JSONArrayUtils.parse("[] ").size());
                assertEquals(0, JSONArrayUtils.parse("[]\n").size());
                assertEquals(0, JSONArrayUtils.parse("[]\r\n").size());
        }


        @Test
        void toStringList() {

                JSONArray jsonArray = new JSONArray();
                jsonArray.add("apple");
                jsonArray.add(1);
                jsonArray.add(true);

                List<String> stringList = JSONArrayUtils.toStringList(jsonArray);
                assertEquals("apple", stringList.get(0));
                assertEquals("1", stringList.get(1));
                assertEquals("true", stringList.get(2));
                assertEquals(3, stringList.size());
        }


        @Test
        void toStringListNullInput() {

                assertTrue(JSONArrayUtils.toStringList(null).isEmpty());
        }


        @Test
        void toStringListEmptyInput() {

                assertTrue(JSONArrayUtils.toStringList(new JSONArray()).isEmpty());
        }


        @Test
        void toStringSet() {

                JSONArray jsonArray = new JSONArray();
                jsonArray.add("apple");
                jsonArray.add(1);
                jsonArray.add(true);

                Set<String> stringSet = JSONArrayUtils.toStringSet(jsonArray);
                List<String> stringList = new ArrayList<>(stringSet);

                assertEquals("apple", stringList.get(0));
                assertEquals("1", stringList.get(1));
                assertEquals("true", stringList.get(2));
                assertEquals(3, stringSet.size());
        }


        @Test
        void toStringSetRemovesDuplicates() {

                JSONArray jsonArray = new JSONArray();
                jsonArray.add("apple");
                jsonArray.add("pear");
                jsonArray.add("apple");

                Set<String> stringSet = JSONArrayUtils.toStringSet(jsonArray);
                List<String> stringList = new ArrayList<>(stringSet);

                assertEquals("apple", stringList.get(0));
                assertEquals("pear", stringList.get(1));
                assertEquals(2, stringSet.size());
        }


        @Test
        void toStringSetSkipsNullItems() {

                JSONArray jsonArray = new JSONArray();
                jsonArray.add("apple");
                jsonArray.add(null);
                jsonArray.add("pear");

                Set<String> stringSet = JSONArrayUtils.toStringSet(jsonArray);
                List<String> stringList = new ArrayList<>(stringSet);

                assertEquals("apple", stringList.get(0));
                assertEquals("pear", stringList.get(1));
                assertEquals(2, stringSet.size());
        }


        @Test
        void toStringSetNullInput() {

                assertTrue(JSONArrayUtils.toStringSet(null).isEmpty());
        }


        @Test
        void toStringSetEmptyInput() {

                assertTrue(JSONArrayUtils.toStringSet(new JSONArray()).isEmpty());
        }


        @Test
        void toURIList()
                throws Exception {

                JSONArray jsonArray = new JSONArray();
                jsonArray.add("https://example.com");
                jsonArray.add("ldap://localhost");

                List<URI> uriList = JSONArrayUtils.toURIList(jsonArray);
                assertEquals("https://example.com", uriList.get(0).toString());
                assertEquals("ldap://localhost", uriList.get(1).toString());
                assertEquals(2, uriList.size());
        }


        @Test
        void toURIListParseException() {

                JSONArray jsonArray = new JSONArray();
                jsonArray.add("https://example.com");
                jsonArray.add("a b c");

                try {
                        JSONArrayUtils.toURIList(jsonArray);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal URI: Illegal character in path at index 1: a b c", e.getMessage());
                }
        }


        @Test
        void toURIListNullInput()
                throws Exception {

                assertTrue(JSONArrayUtils.toURIList(null).isEmpty());
        }


        @Test
        void toURIListEmptyInput()
                throws Exception {

                assertTrue(JSONArrayUtils.toURIList(new JSONArray()).isEmpty());
        }


        @Test
        void toJSONObjectListAsMap()
                throws Exception {

                Map<String, Object> o1 = new HashMap<>();
                o1.put("k1", "v1");

                Map<String, Object> o2 = new HashMap<>();
                o2.put("k2", "v2");

                JSONArray jsonArray = new JSONArray();
                jsonArray.add(o1);
                jsonArray.add(o2);

                List<JSONObject> objectList = JSONArrayUtils.toJSONObjectList(jsonArray);

                assertEquals("v1", objectList.get(0).get("k1"));
                assertEquals("v2", objectList.get(1).get("k2"));
        }
}
