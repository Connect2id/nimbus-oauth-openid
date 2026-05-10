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

package com.nimbusds.openid.federation.sdk.trust;


import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;

import java.net.URI;


/**
 * Entity statement retriever for resolving trust chains.
 */
public interface EntityStatementRetriever {
	
	
	/**
	 * Fetches an entity configuration.
	 *
	 * @param target The entity ID. Must not be {@code null}.
	 *
	 * @return The entity configuration.
	 *
	 * @throws ResolveException If fetching failed.
	 */
	EntityConfiguration fetchEntityConfiguration(final EntityID target)
		throws ResolveException;
	
	
	/**
	 * Fetches a subordinate statement.
	 *
	 * @param fetchEndpoint The federation fetch endpoint. Must not be
	 *                      {@code null}.
	 * @param subject       The subordinate statement subject. Must not be
	 *                      {@code null}.
	 *
	 * @return The subordinate statement.
	 *
	 * @throws ResolveException If fetching failed.
	 */
	SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject)
		throws ResolveException;
}
