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


class ValueOperatorTest {


        @Test
        void actionType() {

                assertEquals(Collections.singleton(ActionType.MODIFY), new ValueOperator().getActionTypes());
        }


        @Test
        void operationName() {

                ValueOperator value = new ValueOperator();
                assertEquals(new OperatorName("value"), value.getOperatorName());
        }


        @Test
        void nullConfig()
                throws Exception {

                ValueOperator value = new ValueOperator();
                value.configure(null);
                assertNull(value.getConfiguredValue());

                assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
                assertNull(value.toJSONObjectEntry().getValue());

                // No metadata parameter
                assertNull(value.apply(null));

                // Boolean metadata parameter
                assertNull(value.apply(true));
                assertNull(value.apply(false));

                // String metadata parameter
                assertNull(value.apply("RS256"));

                // String array metadata parameter
                assertNull(value.apply(Arrays.asList("RS256", "ES256")));

                // JSON object metadata parameter
                JSONObject jsonObject = new JSONObject();
                jsonObject.put("x_param", "123");
                assertNull(value.apply(jsonObject));
        }


        @Test
        void booleanMetadataParameter()
                throws Exception {

                for (boolean config: Arrays.asList(true, false)) {

                        ValueOperator value = new ValueOperator();
                        value.configure(config);
                        assertEquals(config, value.getConfiguredValue());

                        assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
                        assertEquals(config, value.toJSONObjectEntry().getValue());

                        assertEquals(config, value.apply(null));
                        assertEquals(config, value.apply(true));
                        assertEquals(config, value.apply(false));
                }
        }


        @Test
        void numberMetadataParameter()
                throws Exception {

                ValueOperator value = new ValueOperator();
                int config = 200;
                value.configure(config);
                assertEquals(config, value.getConfiguredValue());

                assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
                assertEquals(config, value.toJSONObjectEntry().getValue());

                assertEquals(config, value.apply(null));
                assertEquals(config, value.apply("abc"));
        }


        @Test
        void stringMetadataParameter()
                throws Exception {

                ValueOperator value = new ValueOperator();
                String config = "support@federation.example.com";
                value.configure(config);
                assertEquals(config, value.getConfiguredValue());

                assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
                assertEquals("support@federation.example.com", value.toJSONObjectEntry().getValue());

                assertEquals(config, value.apply(null));
                assertEquals(config, value.apply("abc"));
        }


        @Test
        void stringArrayMetadataParameterParam()
                throws Exception {

                ValueOperator value = new ValueOperator();
                List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
                value.configure(config);
                assertEquals(config, value.getConfiguredValue());

                assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
                assertEquals(config, value.toJSONObjectEntry().getValue());

                assertEquals(config, value.apply(null));
                assertEquals(config, value.apply(Collections.singletonList("abc")));
        }


        @Test
        void jsonObjectMetadataParameter()
                throws Exception {

                ValueOperator value = new ValueOperator();
                JSONObject config = new JSONObject();
                config.put("x_param", "123");
                value.configure(config);
                assertEquals(config, value.getConfiguredValue());

                assertEquals(value.getOperatorName().getValue(), value.toJSONObjectEntry().getKey());
                assertEquals(config, value.toJSONObjectEntry().getValue());

                assertEquals(config, value.apply(null));
                assertEquals(config, value.apply(Collections.singletonList("abc")));
        }


        @Test
        void operatorNotConfigured()
                throws Exception {

                try {
                        new ValueOperator().apply(null);
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The operator must be configured", e.getMessage());
                }

                try {
                        new ValueOperator().apply("RS256");
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The operator must be configured", e.getMessage());
                }
        }


        @Test
        void parseNullConfig()
                throws Exception {

                ValueOperator value = new ValueOperator();
                value.parseConfiguration(null);
                assertNull(value.getConfiguredValue());
        }


        @Test
        void parseBooleanConfig()
                throws Exception {

                ValueOperator value = new ValueOperator();
                value.parseConfiguration(true);
                assertEquals(true, value.getConfiguredValue());
        }


        @Test
        void parseStringConfig()
                throws Exception {

                ValueOperator value = new ValueOperator();
                String config = "support@federation.example.com";
                value.parseConfiguration(config);
                assertEquals(config, value.getConfiguredValue());
        }


        @Test
        void parseStringListConfig()
                throws Exception {

                ValueOperator value = new ValueOperator();
                List<String> config = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
                value.parseConfiguration(config);
                assertEquals(config, value.getConfiguredValue());
        }


        @Test
        void parseJSONObjectConfig()
                throws Exception {

                ValueOperator value = new ValueOperator();
                JSONObject config = new JSONObject();
                config.put("x_param", "123");
                value.parseConfiguration(config);
                assertEquals(config, value.getConfiguredValue());
        }


        @Test
        void mergeBoolean()
                throws Exception {

                ValueOperator merged = (ValueOperator)ValueOperator.create(true).mergeSubordinate(ValueOperator.create(true));
                assertTrue((Boolean)merged.getConfiguredValue());

                try {
                        ValueOperator.create(true).mergeSubordinate(ValueOperator.create(false));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Value mismatch", e.getMessage());
                }
        }


        @Test
        void mergeNumber()
                throws Exception {

                ValueOperator o1 = new ValueOperator();
                o1.configure(400);
                assertEquals(400, o1.getConfiguredValue());

                ValueOperator o2 = new ValueOperator();
                o2.configure(400);
                assertEquals(400, o2.getConfiguredValue());

                assertEquals(o1.getConfiguredValue(), o2.getConfiguredValue());

                ValueOperator merged = (ValueOperator)o1.mergeSubordinate(o2);

                assertEquals(400, merged.getConfiguredValue());

                ValueOperator o3 = new ValueOperator();
                o3.configure(100);

                try {
                        o1.mergeSubordinate(o3);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Value mismatch", e.getMessage());
                }
        }


        @Test
        void mergeString()
                throws Exception {

                ValueOperator o1 = new ValueOperator();
                o1.configure("a");

                ValueOperator o2 = new ValueOperator();
                o2.configure("a");

                ValueOperator merged = (ValueOperator)o1.mergeSubordinate(o2);

                assertEquals("a", merged.getConfiguredValue());

                ValueOperator o3 = new ValueOperator();
                o3.configure("b");

                try {
                        o1.mergeSubordinate(o3);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Value mismatch", e.getMessage());
                }
        }


        @Test
        void mergeStringList()
                throws Exception {

                ValueOperator o1 = new ValueOperator();
                o1.configure(Arrays.asList("a", "b"));

                ValueOperator o2 = new ValueOperator();
                o2.configure(Arrays.asList("a", "b"));

                ValueOperator merged = (ValueOperator)o1.mergeSubordinate(o2);

                assertEquals(Arrays.asList("a", "b"), merged.getConfiguredValue());

                ValueOperator o3 = new ValueOperator();
                o3.configure(Arrays.asList("c", "d"));

                try {
                        o1.mergeSubordinate(o3);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Value mismatch", e.getMessage());
                }
        }


        @Test
        void mergeJsonObject()
                throws Exception {

                JSONObject jsonObject_1 = new JSONObject();
                jsonObject_1.put("key-1", "value-1");

                JSONObject jsonObject_2 = new JSONObject();
                jsonObject_2.put("key-2", "value-2");

                ValueOperator o1 = new ValueOperator();
                o1.configure(jsonObject_1);

                ValueOperator o2 = new ValueOperator();
                o2.configure(jsonObject_1);

                ValueOperator merged = (ValueOperator)o1.mergeSubordinate(o2);

                assertEquals(jsonObject_1, merged.getConfiguredValue());

                ValueOperator o3 = new ValueOperator();
                o3.configure(jsonObject_2);

                try {
                        o1.mergeSubordinate(o3);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Value mismatch", e.getMessage());
                }
        }
}
