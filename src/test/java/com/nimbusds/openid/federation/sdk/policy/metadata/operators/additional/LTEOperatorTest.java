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
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.LTEOperator;
import junit.framework.TestCase;

import java.util.Collections;
import java.util.Map;


public class LTEOperatorTest extends TestCase {


        public void testName() {
                assertEquals("lte", LTEOperator.NAME.getValue());
        }


        public void testCreateAndApply()
                throws PolicyViolationException {

                LTEOperator lte = LTEOperator.create(3600L);
                assertEquals("lte", lte.getOperatorName().getValue());
                assertEquals(3600L, lte.getConfiguredNumber());
                assertEquals(Collections.singleton(ActionType.CHECK), lte.getActionTypes());
                Map.Entry<String, Object> entry = lte.toJSONObjectEntry();
                assertEquals("lte", entry.getKey());
                assertEquals(3600L, entry.getValue());

                assertEquals(3600L, lte.apply(3600L));
                assertEquals(3600, lte.apply(3600));

                assertEquals(600L, lte.apply(600L));
                assertEquals(600, lte.apply(600));

                assertEquals(0L, lte.apply(0L));
                assertEquals(0, lte.apply(0));

                assertNull(lte.apply(null));

                try {
                        lte.apply(3601L);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Failed lte check", e.getMessage());
                }

                try {
                        lte.apply(3601);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Failed lte check", e.getMessage());
                }
        }


        public void testConfigure() {

                LTEOperator lte = new LTEOperator();
                lte.configure(5.15);
                assertEquals(5.15, lte.getConfiguredNumber());
        }


        public void testConfigureNull() {

                LTEOperator lte = new LTEOperator();
                try {
                        lte.configure(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        public void testParseConfiguration()
                throws ParseException {

                LTEOperator lte = new LTEOperator();
                lte.parseConfiguration(3600L);
                assertEquals(3600L, lte.getConfiguredNumber());
        }


        public void testParseConfiguration_parseException() {

                LTEOperator lte = new LTEOperator();
                try {
                        lte.parseConfiguration("apples");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal lte operator configuration", e.getMessage());
                }
        }


        public void testMerge()
                throws PolicyViolationException {

                assertEquals(3600L, ((LTEOperator)LTEOperator.create(3600L).mergeSubordinate(LTEOperator.create(3600L))).getConfiguredNumber());
                assertEquals(1800L, ((LTEOperator)LTEOperator.create(3600L).mergeSubordinate(LTEOperator.create(1800L))).getConfiguredNumber());
                assertEquals(0L, ((LTEOperator)LTEOperator.create(3600L).mergeSubordinate(LTEOperator.create(0L))).getConfiguredNumber());

                try {
                        LTEOperator.create(3600L).mergeSubordinate(LTEOperator.create(3601));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Subordinate lte operator must be less than or equal", e.getMessage());
                }
        }
}
