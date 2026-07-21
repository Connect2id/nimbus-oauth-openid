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

package com.nimbusds.openid.federation.sdk.registration;


import com.nimbusds.oauth2.sdk.id.Identifier;
import net.jcip.annotations.Immutable;


/**
 * OpenID relying party / OAuth 2.0 client registration types in the context of OpenID Federation.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 5.1.2.
 * </ul>
 */
@Immutable
public final class ClientRegistrationType extends Identifier {


        private static final long serialVersionUID = -6029640374256528635L;


        /**
         * Automatic client registration.
         */
        public static final ClientRegistrationType AUTOMATIC = new ClientRegistrationType("automatic");


        /**
         * Explicit client registration at a {@code federation_registration_endpoint}.
         */
        public static final ClientRegistrationType EXPLICIT = new ClientRegistrationType("explicit");


        /**
         * Creates a new client registration type with the specified value.
         *
         * @param value The value. Must not be {@code null}.
         */
        public ClientRegistrationType(final String value) {
                super(value);
        }


        @Override
        public boolean equals(final Object object) {

                return object instanceof ClientRegistrationType &&
                        this.toString().equals(object.toString());
        }
}
