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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONArrayUtils;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class AddOperatorTest {


        @Test
        void actionType() {

                assertEquals(Collections.singleton(ActionType.MODIFY), new AddOperator().getActionTypes());
        }


        @Test
        void stringArrayParam()
                throws Exception {

                AddOperator add = new AddOperator();
                assertEquals(new OperatorName("add"), add.getOperatorName());

                List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");

                add.configure(config);

                assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
                assertEquals(config, add.toJSONObjectEntry().getValue());

                assertEquals(config, add.apply(null));
                assertEquals(config, add.apply(Collections.<String>emptyList()));
                assertEquals(Arrays.asList("support@example.com", config.get(0), config.get(1)), add.apply(Collections.singletonList("support@example.com")));
                assertEquals(Arrays.asList("admin@example.com", "support@example.com", config.get(0), config.get(1)), add.apply(Arrays.asList("admin@example.com", "support@example.com")));

                // Must not add value already present
                assertEquals(config, add.apply(Collections.singletonList("support@federation.example.com")));
        }


        @Test
        void stringArrayParamStaticCreate()
                throws Exception {

                List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");

                AddOperator add = AddOperator.create(config);
                assertEquals(new OperatorName("add"), add.getOperatorName());

                assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
                assertEquals(config, add.toJSONObjectEntry().getValue());

                assertEquals(config, add.apply(null));
                assertEquals(config, add.apply(Collections.<String>emptyList()));
                assertEquals(Arrays.asList("support@example.com", config.get(0), config.get(1)), add.apply(Collections.singletonList("support@example.com")));
                assertEquals(Arrays.asList("admin@example.com", "support@example.com", config.get(0), config.get(1)), add.apply(Arrays.asList("admin@example.com", "support@example.com")));

                // Must not add value already present
                assertEquals(config, add.apply(Collections.singletonList("support@federation.example.com")));
        }


        @Test
        void numberArrayParamStaticCreate()
                throws Exception {

                List<Number> config = Arrays.asList(2, 3);

                AddOperator add = AddOperator.create(config);
                assertEquals(new OperatorName("add"), add.getOperatorName());

                assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
                assertEquals(config, add.toJSONObjectEntry().getValue());

                assertEquals(config, add.apply(null));
                assertEquals(config, add.apply(Collections.<String>emptyList()));
                assertEquals(Arrays.asList(1, config.get(0), config.get(1)), add.apply(Collections.singletonList(1)));
                assertEquals(Arrays.asList(0, 1, config.get(0), config.get(1)), add.apply(Arrays.asList(0, 1)));
        }


        @Test
        void jsonObjectArrayParamStaticCreate()
                throws Exception {

                JSONObject o1 = new JSONObject();
                o1.put("one", 1);

                JSONObject o2 = new JSONObject();
                o2.put("two", 2);

                List<JSONObject> config = Arrays.asList(o1, o2);

                AddOperator add = AddOperator.create(config);
                assertEquals(new OperatorName("add"), add.getOperatorName());

                assertEquals(add.getOperatorName().getValue(), add.toJSONObjectEntry().getKey());
                assertEquals(config, add.toJSONObjectEntry().getValue());

                assertEquals(config, add.apply(null));
                assertEquals(config, add.apply(Collections.<String>emptyList()));

                JSONObject o3 = new JSONObject();
                o3.put("three", 3);

                assertEquals(Arrays.asList(o1, o2), add.apply(Collections.singletonList(o1)));
                assertEquals(Arrays.asList(o1, o3, o2), add.apply(Arrays.asList(o1, o3)));
        }


        @Test
        void resultImmutable()
                throws Exception {

                List<String> result = (List<String>)AddOperator.create(Collections.singletonList("c")).apply(Arrays.asList("a", "b"));

                try {
                        result.add("d");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void illegalState()
                throws Exception {

                try {
                        new AddOperator().apply(Collections.singletonList("a"));
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The operator must be configured", e.getMessage());
                }

                try {
                        new AddOperator().apply(null);
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The operator must be configured", e.getMessage());
                }
        }


        @Test
        void parseConfigString() {

                try {
                        new AddOperator().parseConfiguration("support@federation.example.com");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal add operator configuration", e.getMessage());
                }
        }


        @Test
        void parseConfigStringArray()
                throws Exception {

                AddOperator add = new AddOperator();
                add.parseConfiguration(JSONArrayUtils.parse("[\"support@federation.example.com\",\"admin@federation.example.com\"]"));
                assertEquals(Arrays.asList("support@federation.example.com", "admin@federation.example.com"), add.getConfiguredJSONArray());
        }


        @Test
        void parseConfigNumberArray()
                throws Exception {

                AddOperator add = new AddOperator();
                add.parseConfiguration(JSONArrayUtils.parse("[1,2,3]"));
                assertEquals(Arrays.asList(1L, 2L, 3L), add.getConfiguredJSONArray());
        }


        @Test
        void parseConfigMixedArray()
                throws Exception {

                AddOperator add = new AddOperator();
                add.parseConfiguration(JSONArrayUtils.parse("[\"support@federation.example.com\", 1]"));
                assertEquals(Arrays.asList("support@federation.example.com", 1L), add.getConfiguredJSONArray());
        }


        @Test
        void mergeSingletonStringArraySingletonStringArray()
                throws Exception {

                AddOperator o1 = AddOperator.create(Collections.singletonList("a"));

                AddOperator o2 = AddOperator.create(Collections.singletonList("b"));

                AddOperator merged = (AddOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("a", "b"), merged.getConfiguredJSONArray());
        }


        @Test
        void mergeSingletonStringArrayStringArray()
                throws Exception {

                AddOperator o1 = AddOperator.create(Collections.singletonList("a"));

                AddOperator o2 = AddOperator.create(Arrays.asList("b", "c"));

                AddOperator merged = (AddOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("a", "b", "c"), merged.getConfiguredJSONArray());
        }


        @Test
        void mergeStringArrayStringArray()
                throws Exception {

                AddOperator o1 = AddOperator.create(Arrays.asList("a", "b"));

                AddOperator o2 = AddOperator.create(Arrays.asList("c", "d"));

                AddOperator merged = (AddOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("a", "b", "c", "d"), merged.getConfiguredJSONArray());
        }


        @Test
        void mergeStringArrayStringArrayNoDuplicates()
                throws Exception {

                AddOperator o1 = AddOperator.create(Arrays.asList("a", "b"));

                AddOperator o2 = AddOperator.create(Arrays.asList("b", "c"));

                AddOperator merged = (AddOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("a", "b", "c"), merged.getConfiguredJSONArray());
        }
}
