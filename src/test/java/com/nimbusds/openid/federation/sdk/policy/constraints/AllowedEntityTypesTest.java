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


import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;


class AllowedEntityTypesTest {


        @Test
        void allowAny()
                throws Exception {

                // construct, constant
                for (AllowedEntityTypes constraint: Arrays.asList(new AllowedEntityTypes(null), AllowedEntityTypes.ANY)) {

                        assertTrue(constraint.allowsAny());
                        assertFalse(constraint.allowsNone());
                        assertNull(constraint.getEntityTypes());
                        assertNull(constraint.toStringList());

                        assertTrue(constraint.isAllowed(EntityType.OPENID_PROVIDER));
                        assertTrue(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
                        assertTrue(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));

                        assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));

                        assertEquals(constraint, new AllowedEntityTypes(null));
                        assertEquals(constraint.hashCode(), new AllowedEntityTypes(null).hashCode());
                        assertEquals("null", constraint.toString());

                        assertEquals(constraint, AllowedEntityTypes.parse(constraint.toStringList()));

                        assertEquals(AllowedEntityTypes.ANY, constraint);
                        assertEquals(AllowedEntityTypes.ANY.hashCode(), constraint.hashCode());
                }
        }


        @Test
        void allowNone()
                throws Exception {

                AllowedEntityTypes constraint = new AllowedEntityTypes(Collections.emptySet());

                assertFalse(constraint.allowsAny());
                assertTrue(constraint.allowsNone());
                assertTrue(constraint.getEntityTypes().isEmpty());
                assertTrue(constraint.toStringList().isEmpty());

                assertFalse(constraint.isAllowed(EntityType.OPENID_PROVIDER));
                assertFalse(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_AUTHORIZATION_SERVER));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_CLIENT));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_RESOURCE));

                assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));

                assertTrue(constraint.areAllowed(
                        Collections.singletonList(
                                EntityType.FEDERATION_ENTITY
                        )
                ));

                assertFalse(constraint.areAllowed(
                        Arrays.asList(
                                EntityType.OPENID_PROVIDER,
                                EntityType.OPENID_RELYING_PARTY,
                                EntityType.OAUTH_AUTHORIZATION_SERVER,
                                EntityType.OAUTH_CLIENT,
                                EntityType.OAUTH_RESOURCE
                        )
                ));

                assertEquals(constraint, new AllowedEntityTypes(Collections.emptySet()));
                assertEquals(constraint.hashCode(), new AllowedEntityTypes(Collections.emptySet()).hashCode());

                assertEquals("[]", constraint.toString());

                assertEquals(constraint, AllowedEntityTypes.parse(constraint.toStringList()));

                assertNotSame(AllowedEntityTypes.ANY, constraint);
        }


        @Test
        void allowSpecifiedOne()
                throws Exception {

                EntityType entityType = EntityType.OPENID_PROVIDER;

                AllowedEntityTypes constraint = new AllowedEntityTypes(Collections.singleton(entityType));

                assertFalse(constraint.allowsAny());
                assertFalse(constraint.allowsNone());

                assertEquals(Collections.singleton(entityType), constraint.getEntityTypes());

                assertEquals(Identifier.toStringList(Collections.singleton(entityType)), constraint.toStringList());

                assertTrue(constraint.isAllowed(entityType));
                assertFalse(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_AUTHORIZATION_SERVER));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_CLIENT));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_RESOURCE));

                assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));

                assertTrue(constraint.areAllowed(
                        Arrays.asList(
                                entityType,
                                EntityType.FEDERATION_ENTITY
                        )
                ));

                assertFalse(constraint.areAllowed(
                        Arrays.asList(
                                EntityType.OPENID_RELYING_PARTY,
                                EntityType.OAUTH_AUTHORIZATION_SERVER,
                                EntityType.OAUTH_CLIENT,
                                EntityType.OAUTH_RESOURCE
                        )
                ));

                assertEquals(constraint, new AllowedEntityTypes(Collections.singleton(entityType)));
                assertEquals(constraint.hashCode(), new AllowedEntityTypes(Collections.singleton(entityType)).hashCode());
                assertEquals(constraint.getEntityTypes().toString(), constraint.toString());

                assertEquals(constraint, AllowedEntityTypes.parse(constraint.toStringList()));
        }


        @Test
        void allowSpecifiedTwo()
                throws Exception {

                Set<EntityType> allowed = new HashSet<>(Arrays.asList(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY));

                AllowedEntityTypes constraint = new AllowedEntityTypes(allowed);

                assertFalse(constraint.allowsAny());
                assertFalse(constraint.allowsNone());

                assertEquals(allowed, constraint.getEntityTypes());

                assertEquals(Identifier.toStringList(allowed), constraint.toStringList());

                assertTrue(constraint.isAllowed(EntityType.OPENID_PROVIDER));
                assertTrue(constraint.isAllowed(EntityType.OPENID_RELYING_PARTY));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_AUTHORIZATION_SERVER));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_CLIENT));
                assertFalse(constraint.isAllowed(EntityType.OAUTH_RESOURCE));

                assertTrue(constraint.isAllowed(EntityType.FEDERATION_ENTITY));

                assertEquals(constraint, new AllowedEntityTypes(allowed));
                assertEquals(constraint.hashCode(), new AllowedEntityTypes(allowed).hashCode());
                assertEquals(constraint.getEntityTypes().toString(), constraint.toString());

                assertEquals(constraint, AllowedEntityTypes.parse(constraint.toStringList()));
        }
}
