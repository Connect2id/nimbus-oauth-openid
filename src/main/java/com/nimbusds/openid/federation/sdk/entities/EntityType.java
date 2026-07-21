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
import com.nimbusds.oauth2.sdk.id.Identifier;
import net.jcip.annotations.Immutable;


/**
 * Entity type identifier.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 1.2.
 * </ul>
 */
@Immutable
public final class EntityType extends Identifier {


        private static final long serialVersionUID = 345842707286531482L;


        /**
         * Federation entity ({@code federation_entity}).
         */
        public static final EntityType FEDERATION_ENTITY = new EntityType("federation_entity");


        /**
         * OpenID relying party ({@code openid_relying_party}).
         */
        public static final EntityType OPENID_RELYING_PARTY = new EntityType("openid_relying_party");


        /**
         * OpenID provider ({@code openid_provider}).
         */
        public static final EntityType OPENID_PROVIDER = new EntityType("openid_provider");


        /**
         * OAuth authorisation server ({@code oauth_authorization_server}).
         */
        public static final EntityType OAUTH_AUTHORIZATION_SERVER = new EntityType("oauth_authorization_server");


        /**
         * OAuth client ({@code oauth_client}).
         */
        public static final EntityType OAUTH_CLIENT = new EntityType("oauth_client");


        /**
         * OAuth protected resource ({@code oauth_resource}).
         */
        public static final EntityType OAUTH_RESOURCE = new EntityType("oauth_resource");


        /**
         * Creates a new entity type identifier.
         *
         * @param value The identifier value. Must not be {@code null}.
         */
        public EntityType(final String value) {
                super(value);
        }


        @Override
        public boolean equals(final Object object) {

                return object instanceof EntityType &&
                        this.toString().equals(object.toString());
        }


        /**
         * Parses an entity type identifier from the specified string.
         *
         * @param value The string value.
         *
         * @return The entity type identifier.
         *
         * @throws ParseException If parsing failed.
         */
        public static EntityType parse(final String value)
                throws ParseException {

                if (EntityType.FEDERATION_ENTITY.getValue().equals(value)) {
                        return FEDERATION_ENTITY;
                } else if (EntityType.OPENID_RELYING_PARTY.getValue().equals(value)) {
                        return OPENID_RELYING_PARTY;
                } else if (EntityType.OPENID_PROVIDER.getValue().equals(value)) {
                        return OPENID_PROVIDER;
                } else if (EntityType.OAUTH_AUTHORIZATION_SERVER.getValue().equals(value)) {
                        return OAUTH_AUTHORIZATION_SERVER;
                } else if (EntityType.OAUTH_CLIENT.getValue().equals(value)) {
                        return OAUTH_CLIENT;
                } else if (EntityType.OAUTH_RESOURCE.getValue().equals(value)) {
                        return OAUTH_RESOURCE;
                } else {
                        try {
                                return new EntityType(value);
                        } catch (IllegalArgumentException e) {
                                throw new ParseException(e.getMessage());
                        }
                }
        }
}
