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


import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class MultivaluedMapUtilsTest {


        @Test
        void toSingleValuedMapNull() {

                assertNull(MultivaluedMapUtils.toSingleValuedMap(null));
        }


        @Test
        void toSingleValuedMapOneEntrySingleValuedNull() {

                Map<String, List<String>> in = new HashMap<>();
                in.put("a", Collections.singletonList(null));

                Map<String, String> out = MultivaluedMapUtils.toSingleValuedMap(in);
                assertNull(out.get("a"));
                assertEquals(1, out.size());
        }


        @Test
        void toSingleValuedMapOneEntrySingleValued() {

                Map<String, List<String>> in = new HashMap<>();
                in.put("a", Collections.singletonList("1"));

                Map<String, String> out = MultivaluedMapUtils.toSingleValuedMap(in);
                assertEquals("1", out.get("a"));
                assertEquals(1, out.size());
        }


        @Test
        void toSingleValuedMapOneEntryTwoValues() {

                Map<String, List<String>> in = new HashMap<>();
                in.put("a", Arrays.asList("1", "2"));

                Map<String, String> out = MultivaluedMapUtils.toSingleValuedMap(in);
                assertEquals("1", out.get("a"));
                assertEquals(1, out.size());
        }


        @Test
        void toSingleValuedMapOneEntryThreeValues() {

                Map<String, List<String>> in = new HashMap<>();
                in.put("a", Arrays.asList("1", "2", "3"));

                Map<String, String> out = MultivaluedMapUtils.toSingleValuedMap(in);
                assertEquals("1", out.get("a"));
                assertEquals(1, out.size());
        }


        @Test
        void getKeysWithMoreThanOneValueNull() {

                assertTrue(MultivaluedMapUtils.getKeysWithMoreThanOneValue(null, null).isEmpty());
        }


        @Test
        void getKeysWithMoreThanOneValueEmpty() {

                assertTrue(MultivaluedMapUtils.getKeysWithMoreThanOneValue(new HashMap<String, List<String>>(), null).isEmpty());
        }


        @Test
        void getKeysWithMoreThanOneValueNone() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("client_id", Collections.singletonList("123"));
                params.put("response_type", Collections.singletonList("code"));
                params.put("scope", Collections.singletonList("read"));

                assertTrue(MultivaluedMapUtils.getKeysWithMoreThanOneValue(params, null).isEmpty());
        }


        @Test
        void getKeysWithMoreThanOneValueOne() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("client_id", Arrays.asList("123", "456"));
                params.put("response_type", Collections.singletonList("code"));
                params.put("scope", Collections.singletonList("read"));

                Set<String> found = MultivaluedMapUtils.getKeysWithMoreThanOneValue(params, null);
                assertEquals(Collections.singleton("client_id"), found);
        }


        @Test
        void getKeysWithMoreThanOneValueTwo() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("client_id", Arrays.asList("123", "456"));
                params.put("response_type", Arrays.asList("code", "token"));
                params.put("scope", Collections.singletonList("read"));

                Set<String> found = MultivaluedMapUtils.getKeysWithMoreThanOneValue(params, null);
                assertEquals(new HashSet<>(Arrays.asList("client_id", "response_type")), found);
        }


        @Test
        void getKeysWithMoreThanOneValueDuplicates() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("client_id", Arrays.asList("123", "123"));
                params.put("response_type", Arrays.asList("code", "code"));
                params.put("redirect_uri", Arrays.asList("http://localhost", "http://localhost"));
                params.put("scope", Collections.singletonList("read"));

                assertTrue(MultivaluedMapUtils.getKeysWithMoreThanOneValue(params, null).isEmpty());
        }


        @Test
        void getKeysWithMoreThanOneValueException() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("client_id", Collections.singletonList("123"));
                params.put("response_type", Collections.singletonList("code"));
                params.put("scope", Collections.singletonList("read"));
                params.put("resource", Arrays.asList("a", "b"));

                assertTrue(MultivaluedMapUtils.getKeysWithMoreThanOneValue(params, Collections.singleton("resource")).isEmpty());
        }


        @Test
        void getKeysWithMoreThanOneValueOneException() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("client_id", Arrays.asList("123", "456"));
                params.put("response_type", Collections.singletonList("code"));
                params.put("scope", Collections.singletonList("read"));
                params.put("resource", Arrays.asList("a", "b"));

                Set<String> found = MultivaluedMapUtils.getKeysWithMoreThanOneValue(params, Collections.singleton("resource"));
                assertEquals(Collections.singleton("client_id"), found);
        }
}
