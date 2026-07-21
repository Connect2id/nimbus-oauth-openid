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
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.GTEOperator;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;


class GTEOperatorTest {


	@Test
	void name() {
                assertEquals("gte", GTEOperator.NAME.getValue());
        }


	@Test
	void createAndApply()
		throws Exception {

                GTEOperator gte = GTEOperator.create(600L);
                assertEquals("gte", gte.getOperatorName().getValue());
                assertEquals(600L, gte.getConfiguredNumber());
                assertEquals(Collections.singleton(ActionType.CHECK), gte.getActionTypes());
                Map.Entry<String, Object> entry = gte.toJSONObjectEntry();
                assertEquals("gte", entry.getKey());
                assertEquals(600L, entry.getValue());

                assertEquals(3600L, gte.apply(3600L));
                assertEquals(3600, gte.apply(3600));

                assertEquals(600L, gte.apply(600L));
                assertEquals(600, gte.apply(600));

                assertNull(gte.apply(null));

                try {
                        gte.apply(0L);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Failed gte check", e.getMessage());
                }

                try {
                        gte.apply(0);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Failed gte check", e.getMessage());
                }
        }


	@Test
	void configure() {

                GTEOperator gte = new GTEOperator();
                gte.configure(5.15);
                assertEquals(5.15, gte.getConfiguredNumber());
        }


	@Test
	void configureNull() {

                GTEOperator gte = new GTEOperator();
                try {
                        gte.configure(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


	@Test
	void parseConfiguration()
		throws Exception {

                GTEOperator gte = new GTEOperator();
                gte.parseConfiguration(600L);
                assertEquals(600L, gte.getConfiguredNumber());
        }


	@Test
	void parseConfigurationParseException() {

                GTEOperator gte = new GTEOperator();
                try {
                        gte.parseConfiguration("apples");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal gte operator configuration", e.getMessage());
                }
        }


	@Test
	void merge()
		throws Exception {

                assertEquals(600L, ((GTEOperator)GTEOperator.create(600L).mergeSubordinate(GTEOperator.create(600L))).getConfiguredNumber());
                assertEquals(1800L, ((GTEOperator)GTEOperator.create(600L).mergeSubordinate(GTEOperator.create(1800L))).getConfiguredNumber());
                assertEquals(3600L, ((GTEOperator)GTEOperator.create(600L).mergeSubordinate(GTEOperator.create(3600L))).getConfiguredNumber());

                try {
                        GTEOperator.create(600L).mergeSubordinate(GTEOperator.create(599L));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Subordinate gte operator must be greater than or equal", e.getMessage());
                }
        }


	@Test
	void isGreaterThanOrEqual() {

                assertTrue(GTEOperator.isGreaterThanOrEqual(100L, 10L));
        }
}
