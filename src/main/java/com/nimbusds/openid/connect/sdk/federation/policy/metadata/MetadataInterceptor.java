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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata;


import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import net.minidev.json.JSONObject;


/**
 * Interceptor of entity type metadata before and after any metadata policies
 * are applied to it.
 */
public interface MetadataInterceptor {


        /**
         * Intercepts the metadata for the specified entity type before any
         * metadata policies are applied to it.
         *
         * @param entityType The entity type. Must not be {@code null}.
         * @param metadata   The metadata.
         *
         * @return The metadata to apply metadata policies on, may be modified.
         *         Not {@code null}.
         *
         * @throws PolicyViolationException If the metadata is rejected due to
         *                                  a policy violation.
         */
        JSONObject onIngress(final EntityType entityType, final JSONObject metadata)
                throws PolicyViolationException;


        /**
         * Intercepts the metadata for the specified entity type after any
         * metadata policies are applied to it.
         *
         * @param entityType The entity type. Must not be {@code null}.
         * @param metadata   The metadata.
         *
         * @return The metadata to use after any metadata policies have been
         *         applied to it, may be modified. Not {@code null}.
         *
         * @throws PolicyViolationException If the metadata is rejected due to
         *                                  a policy violation.
         */
        JSONObject onEgress(final EntityType entityType, final JSONObject metadata)
                throws PolicyViolationException;
}
