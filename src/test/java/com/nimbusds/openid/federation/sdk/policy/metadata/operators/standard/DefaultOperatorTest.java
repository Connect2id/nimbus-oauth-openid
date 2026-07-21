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
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class DefaultOperatorTest {


        @Test
        void actionType() {

                assertEquals(Collections.singleton(ActionType.MODIFY), new DefaultOperator().getActionTypes());
        }


        @Test
        void booleanMetadataParameter()
                throws Exception {

                for (boolean config: Arrays.asList(true, false)) {

                        DefaultOperator defaultOp = new DefaultOperator();
                        assertEquals(new OperatorName("default"), defaultOp.getOperatorName());
                        defaultOp.configure(config);
                        assertEquals(config, defaultOp.getConfiguredValue());

                        assertEquals(defaultOp.getOperatorName().getValue(), defaultOp.toJSONObjectEntry().getKey());
                        assertEquals(config, defaultOp.toJSONObjectEntry().getValue());

                        assertEquals(config, defaultOp.apply(null));
                        assertTrue((Boolean)defaultOp.apply(true));
                        assertFalse((Boolean)defaultOp.apply(false));
                }
        }


        @Test
        void stringMetadataParameter()
                throws Exception {

                DefaultOperator defaultOp = new DefaultOperator();
                assertEquals(new OperatorName("default"), defaultOp.getOperatorName());
                String config = "support@federation.example.com";
                defaultOp.configure(config);
                assertEquals(config, defaultOp.getConfiguredValue());

                assertEquals(defaultOp.getOperatorName().getValue(), defaultOp.toJSONObjectEntry().getKey());
                assertEquals(config, defaultOp.toJSONObjectEntry().getValue());

                assertEquals(config, defaultOp.apply(null));
                assertEquals("admin@example.com", defaultOp.apply("admin@example.com"));
        }


        @Test
        void stringListMetadataParameter()
                throws Exception {

                DefaultOperator defaultOp = new DefaultOperator();
                assertEquals(new OperatorName("default"), defaultOp.getOperatorName());
                List<String> stringListParam = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
                defaultOp.configure(stringListParam);
                assertEquals(stringListParam, defaultOp.getConfiguredValue());

                assertEquals(defaultOp.getOperatorName().getValue(), defaultOp.toJSONObjectEntry().getKey());
                assertEquals(stringListParam, defaultOp.toJSONObjectEntry().getValue());

                assertEquals(stringListParam, defaultOp.apply(null));
                assertEquals(Arrays.asList("support@example.com", "admin@example.com"), defaultOp.apply(Arrays.asList("support@example.com", "admin@example.com")));
        }


        @Test
        void valueMustNotBeNull() {

                try {
                        DefaultOperator.create(null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The default value must not be null", e.getMessage());
                }

                try {
                        DefaultOperator defaultOp = new DefaultOperator();
                        defaultOp.configure(null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The default value must not be null", e.getMessage());
                }
        }


        @Test
        void illegalState()
                throws Exception {

                try {
                        new DefaultOperator().apply(null);
                        fail();
                } catch (IllegalStateException e) {
                        assertEquals("The operator must be configured", e.getMessage());
                }
        }


        @Test
        void parseBooleanConfiguration()
                throws Exception {

                DefaultOperator defaultOp = new DefaultOperator();
                defaultOp.parseConfiguration(true);
                assertEquals(true, defaultOp.getConfiguredValue());
        }


        @Test
        void parseStringConfiguration()
                throws Exception {

                DefaultOperator defaultOp = new DefaultOperator();
                defaultOp.parseConfiguration("support@federation.example.com");
                assertEquals("support@federation.example.com", defaultOp.getConfiguredValue());
        }


        @Test
        void parseStringListConfiguration()
                throws Exception {

                DefaultOperator defaultOp = new DefaultOperator();
                List<String> stringListParam = Arrays.asList("support@federation.example.com", "admin@federation.example.com");
                defaultOp.parseConfiguration(stringListParam);
                assertEquals(stringListParam, defaultOp.getConfiguredValue());
        }


        @Test
        void parseNull() {

                DefaultOperator defaultOp = new DefaultOperator();
                try {
                        defaultOp.parseConfiguration(null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The default value must not be null", e.getMessage());
                }
        }


        @Test
        void mergeBoolean()
                throws Exception {

                DefaultOperator merged = (DefaultOperator)DefaultOperator.create(true).mergeSubordinate(DefaultOperator.create(true));
                assertEquals(true, merged.getConfiguredValue());

                try {
                        DefaultOperator.create(true).mergeSubordinate(DefaultOperator.create(false));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Subordinate default operator does not match", e.getMessage());
                }
        }


        @Test
        void mergeString()
                throws Exception {

                DefaultOperator merged = (DefaultOperator)DefaultOperator.create("a").mergeSubordinate(DefaultOperator.create("a"));
                assertEquals("a", merged.getConfiguredValue());

                try {
                        DefaultOperator.create("a").mergeSubordinate(DefaultOperator.create("b"));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Subordinate default operator does not match", e.getMessage());
                }
        }


        @Test
        void mergeStringList()
                throws Exception {

                DefaultOperator merged = (DefaultOperator)DefaultOperator.create(Arrays.asList("a", "b"))
                                                                         .mergeSubordinate(DefaultOperator.create(Arrays.asList("a", "b")));

                assertEquals(Arrays.asList("a", "b"), merged.getConfiguredValue());

                try {
                        DefaultOperator.create(Arrays.asList("a", "b")).mergeSubordinate(DefaultOperator.create(Arrays.asList("c", "d")));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Subordinate default operator does not match", e.getMessage());
                }
        }
}
