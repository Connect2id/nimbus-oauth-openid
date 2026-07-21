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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class EntityTypeTest {


        @Test
        void constants() {

                assertEquals("federation_entity", EntityType.FEDERATION_ENTITY.getValue());
                assertEquals("openid_relying_party", EntityType.OPENID_RELYING_PARTY.getValue());
                assertEquals("openid_provider", EntityType.OPENID_PROVIDER.getValue());
                assertEquals("oauth_authorization_server", EntityType.OAUTH_AUTHORIZATION_SERVER.getValue());
                assertEquals("oauth_client", EntityType.OAUTH_CLIENT.getValue());
                assertEquals("oauth_resource", EntityType.OAUTH_RESOURCE.getValue());
        }


        @Test
        void constructor()
                throws Exception {

                EntityType type = new EntityType("some-value");
                assertEquals("some-value", type.getValue());

                assertEquals(new EntityType("some-value"), type);
                assertEquals(new EntityType("some-value").hashCode(), type.hashCode());

                assertEquals(EntityType.parse(type.getValue()), type);
                assertEquals(EntityType.parse(type.getValue()).hashCode(), type.hashCode());
        }


        @Test
        void inequality() {

                assertNotEquals(new EntityType("a"), new EntityType("b"));
                assertNotEquals(new EntityType("a").hashCode(), new EntityType("b").hashCode());
        }


        @Test
        void parse()
                throws Exception {

                assertEquals(EntityType.FEDERATION_ENTITY, EntityType.parse(EntityType.FEDERATION_ENTITY.getValue()));
                assertEquals(EntityType.OPENID_RELYING_PARTY, EntityType.parse(EntityType.OPENID_RELYING_PARTY.getValue()));
                assertEquals(EntityType.OPENID_PROVIDER, EntityType.parse(EntityType.OPENID_PROVIDER.getValue()));
                assertEquals(EntityType.OAUTH_AUTHORIZATION_SERVER, EntityType.parse(EntityType.OAUTH_AUTHORIZATION_SERVER.getValue()));
                assertEquals(EntityType.OAUTH_CLIENT, EntityType.parse(EntityType.OAUTH_CLIENT.getValue()));
                assertEquals(EntityType.OAUTH_RESOURCE, EntityType.parse(EntityType.OAUTH_RESOURCE.getValue()));
                assertEquals(new EntityType("iot_device"), EntityType.parse("iot_device"));
        }


        @Test
        void constructFromEmptyString() {

                try {
                        new EntityType("");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseFromEmptyString() {

                try {
                        EntityType.parse("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void constructFromNullString() {

                try {
                        new EntityType(null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseFromNullString() {

                try {
                        EntityType.parse(null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }
}
