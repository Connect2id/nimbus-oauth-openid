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


import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class SubsetOfOperatorTest {


        @Test
        void actionType() {

                assertEquals(new HashSet<>(Arrays.asList(ActionType.CHECK, ActionType.MODIFY)), new SubsetOfOperator().getActionTypes());
        }


        @Test
        void subsetNoMetadataParameter()
                throws Exception {

                List<String> config = Arrays.asList("code", "code token", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                assertNull(subsetOf.apply(null));
        }


        @Test
        void subset1()
                throws Exception {

                List<String> config = Arrays.asList("code", "code token", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                List<String> param = Arrays.asList("code", "code id_token token", "code id_token");

                assertEquals(Arrays.asList("code", "code id_token"), subsetOf.apply(param));
        }


        @Test
        void subset2()
                throws Exception {

                List<String> config = Arrays.asList("code", "code token", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                List<String> param = Collections.singletonList("code");

                assertEquals(Collections.singletonList("code"), subsetOf.apply(param));
        }


        @Test
        void subset3()
                throws Exception {

                List<String> config = Collections.singletonList("code");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                List<String> param = Arrays.asList("code", "code id_token token", "code id_token");

                assertEquals(Collections.singletonList("code"), subsetOf.apply(param));
        }


        @Test
        void subset4()
                throws Exception {

                List<Number> config = Collections.singletonList(1);

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                List<Number> param = Arrays.asList(1, 2, 3);

                assertEquals(Collections.singletonList((Number)1), subsetOf.apply(param));
        }


        @Test
        void subsetEmptyIntersection()
                throws Exception {

                List<String> config = Arrays.asList("code", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                List<String> param = Collections.singletonList("id_token");

                assertNull(subsetOf.apply(param));
        }


        @Test
        void subsetParameterEqualsConfig()
                throws Exception {

                List<String> config = Arrays.asList("code", "code token", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                List<String> param = config;

                assertEquals(config, subsetOf.apply(param));
        }


        @Test
        void subsetUnsupportedTypeBoolean() {

                try {
                        SubsetOfOperator.create(Arrays.asList("code", "code token", "code id_token"))
                                        .apply(true);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unsupported type", e.getMessage());
                }
        }


        @Test
        void subsetUnsupportedTypeNumber() {

                try {
                        SubsetOfOperator.create(Arrays.asList("code", "code token", "code id_token"))
                                        .apply(3.14);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unsupported type", e.getMessage());
                }
        }


        @Test
        void emptyConfiguration()
                throws Exception {

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.configure(Collections.<String>emptyList());
                assertTrue(subsetOf.getConfiguredJSONArray().isEmpty());

                assertNull(subsetOf.apply(Arrays.asList("code", "id_token")));
        }


        @Test
        void subsetEmptyParameter()
                throws Exception {

                List<String> config = Arrays.asList("code", "code token", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                assertNull(subsetOf.apply(Collections.<String>emptyList()));
        }


        @Test
        void subsetNoParameter()
                throws Exception {

                List<String> config = Arrays.asList("code", "code token", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                assertEquals(new OperatorName("subset_of"), subsetOf.getOperatorName());
                subsetOf.configure(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                assertNull(subsetOf.apply(null));
        }


        @Test
        void notConfigured()
                throws Exception {

                try {
                        new SubsetOfOperator().apply(null);
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The operator must be configured", e.getMessage());
                }
        }


        @Test
        void parseConfigurationStringArray()
                throws Exception {

                List<String> config = Arrays.asList("code", "code token", "code id_token");

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.parseConfiguration(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                assertEquals(subsetOf.getOperatorName().getValue(), subsetOf.toJSONObjectEntry().getKey());
                assertEquals(config, subsetOf.toJSONObjectEntry().getValue());

                assertEquals(Arrays.asList("code", "code id_token"), subsetOf.apply(Arrays.asList("code", "code id_token", "id_token")));
        }


        @Test
        void parseConfigurationObjectArray()
                throws Exception {

                JSONObject o1 = new JSONObject();
                o1.put("one", 1);

                JSONObject o2 = new JSONObject();
                o2.put("two", 2);

                JSONObject o3 = new JSONObject();
                o3.put("three", 3);

                JSONObject o4 = new JSONObject();
                o3.put("four", 4);

                List<?> config = Arrays.asList(o1, o2, o3);

                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.parseConfiguration(config);
                assertEquals(config, subsetOf.getConfiguredJSONArray());

                assertEquals(subsetOf.getOperatorName().getValue(), subsetOf.toJSONObjectEntry().getKey());
                assertEquals(config, subsetOf.toJSONObjectEntry().getValue());

                assertEquals(Arrays.asList(o1, o2), subsetOf.apply(Arrays.asList(o1, o2, o4)));
        }


        @Test
        void merge()
                throws Exception {

                List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
                List<String> config_2 = Arrays.asList("openid", "eduperson", "address");

                SubsetOfOperator o1 = new SubsetOfOperator();
                o1.configure(config_1);
                SubsetOfOperator o2 = new SubsetOfOperator();
                o2.configure(config_2);

                SubsetOfOperator merged = (SubsetOfOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("openid", "eduperson"), merged.getConfiguredJSONArray());
        }


        @Test
        void mergeNoIntersection() {

                List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
                List<String> config_2 = Arrays.asList("email", "address");

                SubsetOfOperator o1 = new SubsetOfOperator();
                o1.configure(config_1);
                SubsetOfOperator o2 = new SubsetOfOperator();
                o2.configure(config_2);

                try {
                        o1.mergeSubordinate(o2);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Subordinate subset_of operator merge produces empty intersection", e.getMessage());
                }
        }
}
