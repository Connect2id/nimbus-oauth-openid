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

package com.nimbusds.openid.federation.sdk.policy.constraints;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.policy.constraints.*;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.util.*;


public class ConstraintsTest extends TestCase {
	
	
	public void testNoConstraintsConstant() {
		
		assertEquals(-1, Constraints.NONE.getMaxPathLength());
		assertEquals(NamingConstraints.NONE, Constraints.NONE.getNamingConstraints());
		assertNull(Constraints.NONE.getNamingConstraints().getPermittedEntityIDs());
		assertNull(Constraints.NONE.getNamingConstraints().getExcludedEntityIDs());
		assertTrue(Constraints.NONE.getAllowedEntityTypes().allowsAny());
	}
	
	
	public void testDefaultConstructorEquality() throws ParseException {
		
		for (Constraints c: Arrays.asList(
			new Constraints(),
			new Constraints(-1, null, null))) {
			
			assertEquals(-1, c.getMaxPathLength());
			assertEquals(NamingConstraints.NONE, c.getNamingConstraints());
			assertNull(c.getNamingConstraints().getPermittedEntityIDs());
			assertNull(c.getNamingConstraints().getExcludedEntityIDs());
			assertTrue(c.getAllowedEntityTypes().allowsAny());
			
			JSONObject jsonObject = c.toJSONObject();
			assertTrue(jsonObject.isEmpty());
			String json = c.toJSONString();
			assertEquals("{}", json);
			
			c = Constraints.parse(jsonObject);
			assertEquals(-1, c.getMaxPathLength());
			assertEquals(NamingConstraints.NONE, c.getNamingConstraints());
			assertNull(c.getNamingConstraints().getPermittedEntityIDs());
			assertNull(c.getNamingConstraints().getExcludedEntityIDs());
			assertTrue(c.getAllowedEntityTypes().allowsAny());
		}
	}
	
	
	public void testFullySpecified() throws ParseException {
		
		int maxPathLength = 3;

		List<EntityIDMatch> permitted = new LinkedList<>();
		permitted.add(new EntityIDExactMatch(new EntityID("https://example.com")));
		permitted.add(new EntityIDExactMatch(new EntityID("https://example.org")));
		
		List<EntityIDMatch> excluded = new LinkedList<>();
		excluded.add(new EntityIDSubtreeMatch("https://.abc.example.org"));
		excluded.add(new EntityIDSubtreeMatch("https://.xyz.example.org"));

		NamingConstraints namingConstraints = new NamingConstraints(permitted, excluded);
		
		Set<EntityType> leafTypes = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));
		AllowedEntityTypes leafEntityTypeConstraint = new AllowedEntityTypes(leafTypes);
		
		Constraints c = new Constraints(3, namingConstraints, leafEntityTypeConstraint);
		assertEquals(maxPathLength, c.getMaxPathLength());
		assertEquals(namingConstraints, c.getNamingConstraints());
		assertEquals(leafEntityTypeConstraint, c.getAllowedEntityTypes());
		
		JSONObject jsonObject = c.toJSONObject();
		assertEquals(3, JSONObjectUtils.getInt(jsonObject, "max_path_length"));
		
		JSONObject namingConstraintsJSONObject = JSONObjectUtils.getJSONObject(jsonObject, "naming_constraints");
		assertEquals(Arrays.asList(permitted.get(0).toString(), permitted.get(1).toString()), JSONObjectUtils.getStringList(namingConstraintsJSONObject, "permitted"));
		assertEquals(Arrays.asList(excluded.get(0).toString(), excluded.get(1).toString()), JSONObjectUtils.getStringList(namingConstraintsJSONObject, "excluded"));
		assertEquals(2, namingConstraintsJSONObject.size());
		
		assertEquals(leafEntityTypeConstraint.toStringList(), JSONObjectUtils.getStringList(jsonObject, "allowed_entity_types"));
		
		assertEquals(3, jsonObject.size());
		
		c = Constraints.parse(jsonObject);
		
		assertEquals(maxPathLength, c.getMaxPathLength());
		assertEquals(namingConstraints, c.getNamingConstraints());
		assertEquals(leafEntityTypeConstraint, c.getAllowedEntityTypes());
	}
	
	
	public void testParse_emptyNamingConstraints() throws ParseException {
		
		JSONObject jsonObject = new JSONObject();
		jsonObject.put("max_path_length", 10);
		jsonObject.put("naming_constraints", new JSONObject());
		
		Constraints c = Constraints.parse(jsonObject);
		assertEquals(10, c.getMaxPathLength());
		assertEquals(NamingConstraints.NONE, c.getNamingConstraints());
		assertEquals(AllowedEntityTypes.ANY, c.getAllowedEntityTypes());
	}
	
	
	public void testParse_nullNamingConstraints() throws ParseException {
		
		JSONObject jsonObject = new JSONObject();
		jsonObject.put("max_path_length", 10);
		jsonObject.put("naming_constraints", null);
		
		Constraints c = Constraints.parse(jsonObject);
		assertEquals(10, c.getMaxPathLength());
		assertEquals(NamingConstraints.NONE, c.getNamingConstraints());
		assertEquals(AllowedEntityTypes.ANY, c.getAllowedEntityTypes());
	}
	
	
	public void testParse_nullNamingConstraintsMembers() throws ParseException {
		
		JSONObject jsonObject = new JSONObject();
		jsonObject.put("max_path_length", 10);
		
		JSONObject namingConstraints = new JSONObject();
		namingConstraints.put("permitted", null);
		namingConstraints.put("excluded", null);
		jsonObject.put("naming_constraints", namingConstraints);
		
		Constraints c = Constraints.parse(jsonObject);
		assertEquals(10, c.getMaxPathLength());
		assertEquals(NamingConstraints.NONE, c.getNamingConstraints());
		assertEquals(AllowedEntityTypes.ANY, c.getAllowedEntityTypes());
	}
	
	
	public void testEquality() {
		
		assertEquals(
			new Constraints(10, null, null),
			new Constraints(10, null, null)
		);
		
		assertEquals(
			new Constraints(
				10,
				new NamingConstraints(
					Collections.singletonList((EntityIDMatch) new EntityIDExactMatch(new EntityID("https://example.com"))),
					Collections.singletonList((EntityIDMatch) new EntityIDSubtreeMatch("https://.abc.example.com"))
				),
				null
			),
			new Constraints(
				10,
				new NamingConstraints(
					Collections.singletonList((EntityIDMatch) new EntityIDExactMatch(new EntityID("https://example.com"))),
					Collections.singletonList((EntityIDMatch) new EntityIDSubtreeMatch("https://.abc.example.com"))
				),
			null
			)
		);
		
		assertEquals(
			new Constraints(
				10,
				new NamingConstraints(
					Collections.singletonList((EntityIDMatch) new EntityIDExactMatch(new EntityID("https://example.com"))),
					Collections.singletonList((EntityIDMatch) new EntityIDSubtreeMatch("https://.abc.example.com"))
				),
				new AllowedEntityTypes(Collections.singleton(EntityType.OPENID_RELYING_PARTY))
			),
			new Constraints(
				10,
				new NamingConstraints(
					Collections.singletonList((EntityIDMatch) new EntityIDExactMatch(new EntityID("https://example.com"))),
					Collections.singletonList((EntityIDMatch) new EntityIDSubtreeMatch("https://.abc.example.com"))
				),
				new AllowedEntityTypes(Collections.singleton(EntityType.OPENID_RELYING_PARTY))
			)
		);
	}
	
	
	public void testIsPermitted_rejectNegativePathLength() {
		
		try {
			new Constraints().isPermitted(-1);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The path length must not be negative", e.getMessage());
		}
		
		try {
			new Constraints().isPermitted(-1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The path length must not be negative", e.getMessage());
		}
	}
	
	
	public void testIsPermitted_numIntermediatesInPath_0() {
		
		Constraints c = new Constraints(0);
		assertEquals(0, c.getMaxPathLength());
		
		assertTrue(c.isPermitted(0));
		assertFalse(c.isPermitted(1));
		assertFalse(c.isPermitted(2));
		assertFalse(c.isPermitted(3));
	}
	
	
	public void testIsPermitted_numIntermediatesInPath_5() {
		
		Constraints c = new Constraints(5);
		assertEquals(5, c.getMaxPathLength());
		
		assertTrue(c.isPermitted(0));
		assertTrue(c.isPermitted(1));
		assertTrue(c.isPermitted(2));
		assertTrue(c.isPermitted(3));
		assertTrue(c.isPermitted(4));
		assertTrue(c.isPermitted(5));
		assertFalse(c.isPermitted(6));
	}
	
	
	public void testIsPermitted_default() {
		
		Constraints c = new Constraints();
		
		assertTrue(c.isPermitted(0, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(2, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
	}
	
	
	public void testIsPermitted_pathLength() {
		
		Constraints c = new Constraints(0, null, null);
		
		assertTrue(c.isPermitted(0, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(2, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		
		c = new Constraints(1, null, null);
		
		assertTrue(c.isPermitted(0, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(2, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		
		c = new Constraints(2, null, null);
		
		assertTrue(c.isPermitted(0, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(2, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
	}
	
	
	public void testIsPermitted_permitted() throws ParseException {
		
		List<EntityIDMatch> permitted = Arrays.asList(
			EntityIDMatch.parse("https://.example.com"),
			EntityIDMatch.parse("https://rp.example.org")
		);

		NamingConstraints namingConstraints = new NamingConstraints(permitted, null);
		
		Constraints c = new Constraints(5, namingConstraints, null);
		
		assertTrue(c.isPermitted(1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://a.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://b.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://c.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(1, new EntityID("https://example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(1, new EntityID("https://example.net"), EntityType.OPENID_RELYING_PARTY));
	}
	
	
	public void testIsPermitted_excluded() throws ParseException {
		
		List<EntityIDMatch> excluded = Arrays.asList(
			EntityIDMatch.parse("https://.example.com"),
			EntityIDMatch.parse("https://rp.example.org")
		);

		NamingConstraints namingConstraints = new NamingConstraints(null, excluded);
		
		Constraints c = new Constraints(5, namingConstraints, null);
		
		assertFalse(c.isPermitted(1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(1, new EntityID("https://a.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(1, new EntityID("https://b.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertFalse(c.isPermitted(1, new EntityID("https://c.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://example.net"), EntityType.OPENID_RELYING_PARTY));
	}
	
	
	public void testIsPermitted_permitted_excluded() throws ParseException {
		
		List<EntityIDMatch> permitted = Arrays.asList(
			EntityIDMatch.parse("https://rp.example.org"),
			EntityIDMatch.parse("https://.example.com"),
			EntityIDMatch.parse("https://.example.net")
		);
		
		List<EntityIDMatch> excluded = Collections.singletonList(EntityIDMatch.parse("https://op.example.net")); // override

		NamingConstraints namingConstraints = new NamingConstraints(permitted, excluded);
		
		Constraints c = new Constraints(5, namingConstraints, null);
		
		assertTrue(c.isPermitted(1, new EntityID("https://rp.example.com"), EntityType.OPENID_RELYING_PARTY));
		assertTrue(c.isPermitted(1, new EntityID("https://a.example.com"), EntityType.OAUTH_RESOURCE));
		assertTrue(c.isPermitted(1, new EntityID("https://b.example.com"), EntityType.OAUTH_RESOURCE));
		assertTrue(c.isPermitted(1, new EntityID("https://c.example.com"), EntityType.OAUTH_RESOURCE));
		assertFalse(c.isPermitted(1, new EntityID("https://example.com"), EntityType.OAUTH_CLIENT));
		assertFalse(c.isPermitted(1, new EntityID("https://example.net"), EntityType.OAUTH_CLIENT));
		assertFalse(c.isPermitted(1, new EntityID("https://op.example.net"), EntityType.OPENID_PROVIDER));
		assertTrue(c.isPermitted(1, new EntityID("https://a.example.net"), EntityType.OAUTH_RESOURCE));
		assertTrue(c.isPermitted(1, new EntityID("https://b.example.net"), EntityType.OAUTH_RESOURCE));
		assertTrue(c.isPermitted(1, new EntityID("https://c.example.net"), EntityType.OAUTH_RESOURCE));
		assertFalse(c.isPermitted(1, new EntityID("https://some.host.com"), EntityType.OAUTH_CLIENT));
	}
	
	
	public void testParseExample() throws ParseException {
	
		String json =
			"{" +
			"  \"naming_constraints\": {" +
			"    \"permitted\": [" +
			"      \"https://.example.com\"" +
			"    ]," +
			"    \"excluded\": [" +
			"      \"https://east.example.com\"" +
			"    ]" +
			"  }," +
			"  \"max_path_length\": 2," +
			"  \"allowed_entity_types\": [\"openid_provider\", \"openid_relying_party\"]" +
			"}";
		
		Constraints c = Constraints.parse(JSONObjectUtils.parse(json));
		
		assertEquals(2, c.getMaxPathLength());
		
		assertEquals(Collections.singletonList(new EntityIDSubtreeMatch("https://.example.com")), c.getNamingConstraints().getPermittedEntityIDs());
		assertEquals(Collections.singletonList(new EntityIDExactMatch(new EntityID("https://east.example.com"))), c.getNamingConstraints().getExcludedEntityIDs());
		
		assertEquals(new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY)), c.getAllowedEntityTypes().getEntityTypes());
	}
}
