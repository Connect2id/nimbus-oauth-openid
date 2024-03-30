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

package com.nimbusds.openid.connect.sdk.federation.policy.constraints;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;


public class EntityTypeConstraintTest extends TestCase {
	
	
	public void testAllowAny() throws ParseException {

		// construct, constant
		for (EntityTypeConstraint constraint: Arrays.asList(new EntityTypeConstraint(null), EntityTypeConstraint.ALLOW_ANY)) {

			assertTrue(constraint.allowsAny());
			assertFalse(constraint.allowsNone());
			assertNull(constraint.getAllowed());
			assertNull(constraint.getAllowedAsStringList());

			assertTrue(constraint.isAllowed(EntityType.OPENID_PROVIDER));
			assertTrue(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
			assertTrue(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));

			assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));

			assertEquals(constraint, new EntityTypeConstraint(null));
			assertEquals(constraint.hashCode(), new EntityTypeConstraint(null).hashCode());
			assertEquals("null", constraint.toString());

			assertEquals(constraint, EntityTypeConstraint.parse(constraint.getAllowedAsStringList()));

			assertEquals(EntityTypeConstraint.ALLOW_ANY, constraint);
			assertEquals(EntityTypeConstraint.ALLOW_ANY.hashCode(), constraint.hashCode());
		}
	}
	
	
	public void testAllowNone() throws ParseException {
		
		EntityTypeConstraint constraint = new EntityTypeConstraint(Collections.<EntityType>emptySet());
		
		assertFalse(constraint.allowsAny());
		assertTrue(constraint.allowsNone());
		assertTrue(constraint.getAllowed().isEmpty());
		assertTrue(constraint.getAllowedAsStringList().isEmpty());
		
		assertFalse(constraint.isAllowed(EntityType.OPENID_PROVIDER));
		assertFalse(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_AUTHORIZATION_SERVER));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_CLIENT));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_RESOURCE));

		assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));

		assertEquals(constraint, new EntityTypeConstraint(Collections.<EntityType>emptySet()));
		assertEquals(constraint.hashCode(), new EntityTypeConstraint(Collections.<EntityType>emptySet()).hashCode());

		assertEquals("[]", constraint.toString());
		
		assertEquals(constraint, EntityTypeConstraint.parse(constraint.getAllowedAsStringList()));
		
		assertNotSame(EntityTypeConstraint.ALLOW_ANY, constraint);
	}
	
	
	public void testAllowSpecified_one() throws ParseException {
		
		EntityType entityType = EntityType.OPENID_PROVIDER;
		
		EntityTypeConstraint constraint = new EntityTypeConstraint(Collections.singleton(entityType));
		
		assertFalse(constraint.allowsAny());
		assertFalse(constraint.allowsNone());
		
		assertEquals(Collections.singleton(entityType), constraint.getAllowed());
		
		assertEquals(Identifier.toStringList(Collections.singleton(entityType)), constraint.getAllowedAsStringList());
		
		assertTrue(constraint.isAllowed(entityType));
		assertFalse(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_AUTHORIZATION_SERVER));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_CLIENT));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_RESOURCE));

		assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));
		
		assertEquals(constraint, new EntityTypeConstraint(Collections.singleton(entityType)));
		assertEquals(constraint.hashCode(), new EntityTypeConstraint(Collections.singleton(entityType)).hashCode());
		assertEquals(constraint.getAllowed().toString(), constraint.toString());
		
		assertEquals(constraint, EntityTypeConstraint.parse(constraint.getAllowedAsStringList()));
	}
	
	
	public void testAllowSpecified_two() throws ParseException {
		
		Set<EntityType> allowed = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));
		
		EntityTypeConstraint constraint = new EntityTypeConstraint(allowed);
		
		assertFalse(constraint.allowsAny());
		assertFalse(constraint.allowsNone());
		
		assertEquals(allowed, constraint.getAllowed());
		
		assertEquals(Identifier.toStringList(allowed), constraint.getAllowedAsStringList());
		
		assertTrue(constraint.isAllowed(EntityType.OPENID_PROVIDER));
		assertTrue(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_AUTHORIZATION_SERVER));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_CLIENT));
		assertFalse(constraint.isAllowed(EntityType.OAUTH_RESOURCE));

		assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));

		assertEquals(constraint, new EntityTypeConstraint(allowed));
		assertEquals(constraint.hashCode(), new EntityTypeConstraint(allowed).hashCode());
		assertEquals(constraint.getAllowed().toString(), constraint.toString());
		
		assertEquals(constraint, EntityTypeConstraint.parse(constraint.getAllowedAsStringList()));
	}
}
