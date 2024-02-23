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

package com.nimbusds.openid.connect.sdk.federation.policy.operators;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.policy.framework.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.framework.PolicyViolationException;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;


public class EssentialOperatorTest extends TestCase {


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
			assertEquals("Essential metadata parameter not present", e.getMessage());
		}

		try {
			essential.apply(null);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Essential metadata parameter not present", e.getMessage());
		}
	}
	
	
	public void testBooleanMetadataParameter() throws PolicyViolationException {

		for (boolean isEssential: Arrays.asList(true, false)) {

			EssentialOperator essential = new EssentialOperator();
			assertEquals(new OperatorName("essential"), essential.getOperatorName());
			essential.configure(isEssential);

			assertEquals(essential.getOperatorName().getValue(), essential.toJSONObjectEntry().getKey());
			assertEquals(isEssential, essential.toJSONObjectEntry().getValue());

			assertTrue((Boolean) essential.apply(true));
			assertFalse((Boolean) essential.apply(false));
		}
	}
	

	public void testStringMetadataParameter() throws PolicyViolationException {

		for (boolean isEssential: Arrays.asList(true, false)) {

			EssentialOperator essential = new EssentialOperator();
			assertEquals(new OperatorName("essential"), essential.getOperatorName());
			essential.configure(isEssential);

			assertEquals(essential.getOperatorName().getValue(), essential.toJSONObjectEntry().getKey());
			assertEquals(isEssential, essential.toJSONObjectEntry().getValue());

			assertEquals("abc", essential.apply("abc"));
		}
	}
	

	public void testStringListMetadataParameter() throws PolicyViolationException {

		for (boolean isEssential: Arrays.asList(true, false)) {

			EssentialOperator essential = new EssentialOperator();
			assertEquals(new OperatorName("essential"), essential.getOperatorName());
			essential.configure(isEssential);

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
	
	
	public void testMerge_true_true() throws PolicyViolationException {
		
		EssentialOperator o1 = new EssentialOperator();
		o1.configure(true);
		EssentialOperator o2 = new EssentialOperator();
		o2.configure(true);

		EssentialOperator merged = (EssentialOperator) o1.mergeSubordinate(o2);

                assertTrue(merged.getConfiguredBoolean());
	}
	
	
	public void testMerge_false_false() throws PolicyViolationException {
		
		EssentialOperator o1 = new EssentialOperator();
		o1.configure(false);
		EssentialOperator o2 = new EssentialOperator();
		o2.configure(false);

		EssentialOperator merged = (EssentialOperator) o1.mergeSubordinate(o2);
		
		assertFalse(merged.getConfiguredBoolean());
	}


	public void testMerge_false_true() throws PolicyViolationException {

		EssentialOperator o1 = new EssentialOperator();
		o1.configure(false);
		EssentialOperator o2 = new EssentialOperator();
		o2.configure(true);

		EssentialOperator merged = (EssentialOperator) o1.mergeSubordinate(o2);

		assertTrue(merged.getConfiguredBoolean());
	}
	
	
	public void testMerge_true_false() {
		
		EssentialOperator o1 = new EssentialOperator();
		o1.configure(true);
		EssentialOperator o2 = new EssentialOperator();
		o2.configure(false);
		
		try {
			o1.mergeSubordinate(o2);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Subordinate essential operator must not change the metadata parameter to voluntary", e.getMessage());
		}
	}
}
