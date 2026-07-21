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
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class SupersetOfOperatorTest {


        @Test
        void actionType() {

                assertEquals(Collections.singleton(ActionType.CHECK), new SupersetOfOperator().getActionTypes());
        }


        @Test
        void supersetOf()
                throws Exception {

                List<String> config = Arrays.asList("ES256", "RS256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
                supersetOf.configure(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                List<String> param = Arrays.asList("ES256", "ES384", "RS256", "RS512");

                assertEquals(param, supersetOf.apply(param));
        }


        @Test
        void supersetOfSingleton1()
                throws Exception {

                List<String> config = Collections.singletonList("ES256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
                supersetOf.configure(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                List<String> param = Collections.singletonList("ES256");

                assertEquals(param, supersetOf.apply(param));
        }


        @Test
        void supersetOfSingleton2()
                throws Exception {

                List<String> config = Collections.singletonList("ES256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
                supersetOf.configure(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                List<String> param = Arrays.asList("ES256", "ES384", "ES512");

                assertEquals(param, supersetOf.apply(param));
        }


        @Test
        void supersetOfEmptyMetadataParameter() {

                List<String> config = Arrays.asList("ES256", "RS256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
                supersetOf.configure(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                try {
                        supersetOf.apply(Collections.<String>emptyList());
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Failed superset_of check", e.getMessage());
                }
        }


        @Test
        void supersetOfMissingValue() {

                List<String> config = Arrays.asList("ES256", "RS256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
                supersetOf.configure(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                List<String> param = Collections.singletonList("ES256");

                try {
                        assertEquals(param, supersetOf.apply(param));
                } catch (PolicyViolationException e) {
                        assertEquals("Failed superset_of check", e.getMessage());
                }
        }


        @Test
        void supersetOfMissingTwoValues() {

                List<String> config = Arrays.asList("ES256", "RS256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
                supersetOf.configure(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                List<String> param = Collections.singletonList("PS256");

                try {
                        assertEquals(param, supersetOf.apply(param));
                } catch (PolicyViolationException e) {
                        assertEquals("Failed superset_of check", e.getMessage());
                }
        }


        @Test
        void supersetOfNoMetadataParameter()
                throws Exception {

                List<String> config = Arrays.asList("ES256", "RS256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                assertEquals(new OperatorName("superset_of"), supersetOf.getOperatorName());
                supersetOf.configure(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                assertNull(supersetOf.apply(null));
        }


        @Test
        void supersetOfUnsupportedTypeBoolean() {

                try {
                        assertNull(SupersetOfOperator.create(Arrays.asList("ES256", "RS256")).apply(true));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unsupported type", e.getMessage());
                }
        }


        @Test
        void supersetOfUnsupportedTypeNumber() {

                try {
                        assertNull(SupersetOfOperator.create(Arrays.asList("ES256", "RS256")).apply(3.14));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unsupported type", e.getMessage());
                }
        }


        @Test
        void notConfigured()
                throws Exception {

                try {
                        new SupersetOfOperator().apply(null);
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The operator must be configured", e.getMessage());
                }
        }


        @Test
        void parseConfigurationStringArray()
                throws Exception {

                List<String> config = Arrays.asList("ES256", "RS256");

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                supersetOf.parseConfiguration(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                assertEquals(supersetOf.getOperatorName().getValue(), supersetOf.toJSONObjectEntry().getKey());
                assertEquals(config, supersetOf.toJSONObjectEntry().getValue());

                assertEquals(config, supersetOf.apply(config));
        }


        @Test
        void parseConfigurationNumberArray()
                throws Exception {

                List<Number> config = Arrays.asList(1, 2, 3.14);

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                supersetOf.parseConfiguration(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                assertEquals(supersetOf.getOperatorName().getValue(), supersetOf.toJSONObjectEntry().getKey());
                assertEquals(config, supersetOf.toJSONObjectEntry().getValue());

                assertEquals(config, supersetOf.apply(config));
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

                List<?> config = Arrays.asList(o1, o2, o3);

                SupersetOfOperator supersetOf = new SupersetOfOperator();
                supersetOf.parseConfiguration(config);
                assertEquals(config, supersetOf.getConfiguredJSONArray());

                assertEquals(supersetOf.getOperatorName().getValue(), supersetOf.toJSONObjectEntry().getKey());
                assertEquals(config, supersetOf.toJSONObjectEntry().getValue());

                assertEquals(config, supersetOf.apply(config));
        }


        @Test
        void merge()
                throws Exception {

                List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
                List<String> config_2 = Arrays.asList("openid", "eduperson", "address");

                SupersetOfOperator o1 = new SupersetOfOperator();
                o1.configure(config_1);
                SupersetOfOperator o2 = new SupersetOfOperator();
                o2.configure(config_2);

                SupersetOfOperator merged = (SupersetOfOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("openid", "eduperson", "phone", "address"), merged.getConfiguredJSONArray());
        }


        @Test
        void mergeNoIntersection()
                throws Exception {

                List<String> config_1 = Arrays.asList("openid", "eduperson", "phone");
                List<String> config_2 = Arrays.asList("email", "address");

                SupersetOfOperator o1 = new SupersetOfOperator();
                o1.configure(config_1);
                SupersetOfOperator o2 = new SupersetOfOperator();
                o2.configure(config_2);

                SupersetOfOperator merged = (SupersetOfOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("openid", "eduperson", "phone", "email", "address"), merged.getConfiguredJSONArray());
        }
}
