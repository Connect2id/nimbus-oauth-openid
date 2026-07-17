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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ActionType;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;

import static org.junit.Assert.*;


public class ExceptOperatorTest {


        @Test
        public void testName() {

                assertEquals("except", ExceptOperator.NAME.getValue());
        }


        @Test
        public void testCreateAndApply_jsonArrayMetadata()
                throws PolicyViolationException {

                ExceptOperator except = ExceptOperator.create(Collections.singletonList("implicit"));
                assertEquals("except", except.getOperatorName().getValue());
                assertEquals(Collections.singletonList("implicit"), except.getConfiguredJSONArray());
                assertEquals(new HashSet<>(Arrays.asList(ActionType.CHECK, ActionType.MODIFY)), except.getActionTypes());
                Map.Entry<String, Object> entry = except.toJSONObjectEntry();
                assertEquals("except", entry.getKey());
                assertEquals(Collections.singletonList("implicit"), entry.getValue());

                assertEquals(Collections.singletonList("authorization_code") ,except.apply(Collections.singletonList("authorization_code")));
                assertEquals(Arrays.asList("authorization_code", "refresh_token"), except.apply(Arrays.asList("authorization_code", "refresh_token")));
                assertEquals(Collections.emptyList(), except.apply(Collections.emptyList()));

                assertNull(except.apply(null));

                assertEquals(Collections.singletonList("authorization_code"), except.apply(Arrays.asList("authorization_code", "implicit")));
                assertEquals(Collections.emptyList(), except.apply(Collections.singletonList("implicit")));
        }


        @Test
        public void testCreateAndApply_multiValuedConfig_jsonArrayMetadata()
                throws PolicyViolationException {

                ExceptOperator except = ExceptOperator.create(Arrays.asList("implicit", "client_credentials"));
                assertEquals("except", except.getOperatorName().getValue());
                assertEquals(Arrays.asList("implicit", "client_credentials"), except.getConfiguredJSONArray());
                assertEquals(new HashSet<>(Arrays.asList(ActionType.CHECK, ActionType.MODIFY)), except.getActionTypes());
                Map.Entry<String, Object> entry = except.toJSONObjectEntry();
                assertEquals("except", entry.getKey());
                assertEquals(Arrays.asList("implicit", "client_credentials"), entry.getValue());

                assertEquals(Collections.singletonList("authorization_code") ,except.apply(Collections.singletonList("authorization_code")));
                assertEquals(Arrays.asList("authorization_code", "refresh_token"), except.apply(Arrays.asList("authorization_code", "refresh_token")));
                assertEquals(Collections.emptyList(), except.apply(Collections.emptyList()));

                assertNull(except.apply(null));

                assertEquals(Collections.singletonList("authorization_code"), except.apply(Arrays.asList("authorization_code", "implicit", "client_credentials")));
                assertEquals(Collections.singletonList("authorization_code"), except.apply(Arrays.asList("authorization_code", "implicit")));
                assertEquals(Collections.emptyList(), except.apply(Arrays.asList("implicit", "client_credentials")));
                assertEquals(Collections.emptyList(), except.apply(Collections.singletonList("implicit")));
        }


        @Test
        public void testCreateAndApply_stringMetadata()
                throws PolicyViolationException {

                ExceptOperator except = ExceptOperator.create(Collections.singletonList("RS256"));
                assertEquals("except", except.getOperatorName().getValue());
                assertEquals(Collections.singletonList("RS256"), except.getConfiguredJSONArray());
                assertEquals(new HashSet<>(Arrays.asList(ActionType.CHECK, ActionType.MODIFY)), except.getActionTypes());
                Map.Entry<String, Object> entry = except.toJSONObjectEntry();
                assertEquals("except", entry.getKey());
                assertEquals(Collections.singletonList("RS256"), entry.getValue());

                assertEquals("ES256" ,except.apply("ES256"));

                assertNull(except.apply(null));

                try {
                        except.apply("RS256");
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Failed except check", e.getMessage());
                }
        }


        @Test
        public void testConfigure() {

                ExceptOperator except = new ExceptOperator();
                except.configure(Collections.singletonList("RS256"));
                assertEquals(Collections.singletonList("RS256"), except.getConfiguredJSONArray());
        }


        @Test
        public void testConfigureNull() {

                ExceptOperator except = new ExceptOperator();
                try {
                        except.configure(null);
                        fail();
                } catch (NullPointerException e) {
                        // ok
                }
        }


        @Test
        public void testParseConfiguration()
                throws ParseException {

                ExceptOperator except = new ExceptOperator();
                except.parseConfiguration(Collections.singletonList("RS256"));
                assertEquals(Collections.singletonList("RS256"), except.getConfiguredJSONArray());
        }


        @Test
        public void testParseConfiguration_parseException() {

                ExceptOperator except = new ExceptOperator();
                try {
                        except.parseConfiguration("RS256");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal except operator configuration", e.getMessage());
                }
        }

        @Test
        public void testMerge()
                throws PolicyViolationException {

                assertEquals(
                        Arrays.asList("implicit", "client_credentials"),
                        ((ExceptOperator)ExceptOperator.create(Collections.singletonList("implicit"))
                                .mergeSubordinate(
                                        ExceptOperator.create(Collections.singletonList("client_credentials"))
                                ))
                                .getConfiguredJSONArray()
                );

                assertEquals(
                        Arrays.asList("implicit", "client_credentials"),
                        ((ExceptOperator)ExceptOperator.create(Arrays.asList("implicit", "client_credentials"))
                                .mergeSubordinate(
                                        ExceptOperator.create(Collections.singletonList("client_credentials"))
                                ))
                                .getConfiguredJSONArray()
                );
        }
}