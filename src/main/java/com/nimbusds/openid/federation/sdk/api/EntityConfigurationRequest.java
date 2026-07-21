/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.oauth2.sdk.AbstractConfigurationRequest;
import com.nimbusds.oauth2.sdk.WellKnownPathComposeStrategy;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import net.jcip.annotations.Immutable;


/**
 * Federation entity configuration request.
 * <p>Example HTTP request:
 * <pre>
 * GET /.well-known/openid-federation HTTP/1.1
 * Host: example.com
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 9.1.
 * </ul>
 */
@Immutable
public class EntityConfigurationRequest extends AbstractConfigurationRequest {


        /**
         * The well-known path for federation entity configurations.
         */
        public static final String OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH = "/.well-known/openid-federation";


        /**
         * Creates a new federation entity configuration request using the
         * {@link WellKnownPathComposeStrategy#POSTFIX postfix well-known path composition
         * strategy}.
         *
         * @param entityID The entity ID. Must represent a valid URL. Must not be {@code null}.
         */
        public EntityConfigurationRequest(final EntityID entityID) {
                this(entityID, WellKnownPathComposeStrategy.POSTFIX);
        }


        /**
         * Creates a new federation entity configuration request.
         *
         * @param entityID The entity ID. Must represent a valid URL. Must not be {@code null}.
         * @param strategy The well-known path composition strategy. Must not be {@code null}.
         */
        public EntityConfigurationRequest(final EntityID entityID,
                                          final WellKnownPathComposeStrategy strategy) {
                super(entityID.toURI(), OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH, strategy);
        }
}
