/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2023, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.ActionType;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.EssentialOperator;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;


public class EssentialOperatorTest extends TestCase {


	public void testActionType() {

		assertEquals(Collections.singleton(ActionType.CHECK), new EssentialOperator().getActionTypes());
	}


	public void testDefaultConfiguration() {

		EssentialOperator essential = new EssentialOperator();
		assertFalse(essential.getConfiguredBoolean());
	}
	
	
	public void testEssential_noMetadataParameter() {
		
		EssentialOperator essential = new EssentialOperator();
		assertEquals(new OperatorName("essential"), essential.getOperatorName());
		essential.configure(true);
		assertTrue(essential.getConfiguredBoolean());
		
		try {
			essential.apply(null);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed essential check", e.getMessage());
		}

		try {
			essential.apply(null);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Failed essential check", e.getMessage());
		}
	}
	
	
	public void testBooleanMetadataParameter() throws PolicyViolationException {

		for (boolean isEssential: Arrays.asList(true, false)) {

			EssentialOperator essential = EssentialOperator.create(isEssential);
			assertEquals(new OperatorName("essential"), essential.getOperatorName());

			assertEquals(essential.getOperatorName().getValue(), essential.toJSONObjectEntry().getKey());
			assertEquals(isEssential, essential.toJSONObjectEntry().getValue());

			assertTrue((Boolean) essential.apply(true));
			assertFalse((Boolean) essential.apply(false));
		}
	}
	

	public void testStringMetadataParameter() throws PolicyViolationException {

		for (boolean isEssential: Arrays.asList(true, false)) {

			EssentialOperator essential = EssentialOperator.create(isEssential);
			assertEquals(new OperatorName("essential"), essential.getOperatorName());

			assertEquals(essential.getOperatorName().getValue(), essential.toJSONObjectEntry().getKey());
			assertEquals(isEssential, essential.toJSONObjectEntry().getValue());

			assertEquals("abc", essential.apply("abc"));
		}
	}
	

	public void testStringListMetadataParameter() throws PolicyViolationException {

		for (boolean isEssential: Arrays.asList(true, false)) {

			EssentialOperator essential = EssentialOperator.create(isEssential);
			assertEquals(new OperatorName("essential"), essential.getOperatorName());

			assertEquals(essential.getOperatorName().getValue(), essential.toJSONObjectEntry().getKey());
			assertEquals(isEssential, essential.toJSONObjectEntry().getValue());

			assertEquals(Collections.singletonList("abc"), essential.apply(Collections.singletonList("abc")));
		}
	}
	
	
	public void testParseConfiguration() throws ParseException {

		for (boolean isEssential: Arrays.asList(true, false)) {

			EssentialOperator essential = new EssentialOperator();
			essential.parseConfiguration(isEssential);
			assertEquals(isEssential, essential.getConfiguredBoolean());
		}
	}
	

	// merge is logical disjunction
	public void testMerge_true_true() throws PolicyViolationException {
		
		EssentialOperator merged = (EssentialOperator) EssentialOperator.create(true)
			.mergeSubordinate(EssentialOperator.create(true));

                assertTrue(merged.getConfiguredBoolean());
	}


	// merge is logical disjunction
	public void testMerge_false_false() throws PolicyViolationException {
		
		EssentialOperator merged = (EssentialOperator) EssentialOperator.create(false)
			.mergeSubordinate(EssentialOperator.create(false));
		
		assertFalse(merged.getConfiguredBoolean());
	}


	// merge is logical disjunction
	public void testMerge_false_true() throws PolicyViolationException {

		EssentialOperator merged = (EssentialOperator) EssentialOperator.create(true)
			.mergeSubordinate(EssentialOperator.create(false));

		assertTrue(merged.getConfiguredBoolean());
	}


	// merge is logical disjunction
	public void testMerge_true_false() throws PolicyViolationException {

		EssentialOperator merged = (EssentialOperator) EssentialOperator.create(false)
			.mergeSubordinate(EssentialOperator.create(true));

		assertTrue(merged.getConfiguredBoolean());
	}
}
