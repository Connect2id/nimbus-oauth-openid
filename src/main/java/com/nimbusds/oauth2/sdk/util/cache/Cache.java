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

package com.nimbusds.oauth2.sdk.util.cache;


import java.util.Date;


/**
 * Simple key-value cache.
 *
 * <p>Intended for caching federation entity statements during trust chain
 * resolution and related retrieval. Typical type arguments are:
 *
 * <ul>
 *   <li>{@code Cache<EntityID, EntityConfiguration>} &mdash; entity
 *       configurations keyed by the entity identifier ({@code iss} /
 *       {@code sub} of the configuration). {@code get} returns an
 *       {@link com.nimbusds.openid.federation.sdk.entities.EntityConfiguration
 *       EntityConfiguration}. See
 *       {@link com.nimbusds.openid.federation.sdk.entities.EntityID
 *       EntityID}.
 *   <li>{@code Cache<Pair<Issuer, Subject>, SubordinateStatement>} &mdash;
 *       subordinate statements keyed by the issuing federation member
 *       ({@link com.nimbusds.oauth2.sdk.id.Issuer Issuer}) and the
 *       statement subject ({@link com.nimbusds.oauth2.sdk.id.Subject Subject}).
 *       {@code get} returns a
 *       {@link com.nimbusds.openid.federation.sdk.entities.SubordinateStatement
 *       SubordinateStatement}. See
 *       {@link com.nimbusds.oauth2.sdk.util.Pair Pair}.
 * </ul>
 *
 * @param <K> The cache key type.
 * @param <V> The cache value type.
 */
public interface Cache<K, V> {


	/**
	 * Returns the cached value for the specified key.
	 *
	 * <p>Returns {@code null} if:
	 *
	 * <ul>
	 *   <li>no entry exists for the key, or
	 *   <li>the entry's {@code instantExp} (set at {@link #put}) is in the
	 *       past relative to the current time.
	 * </ul>
	 *
	 * @param key The key. Must not be {@code null}.
	 *
	 * @return The cached value, or {@code null} if not found or expired.
	 */
	V get(K key);


	/**
	 * Puts a value into the cache.
	 *
	 * <p>For {@link com.nimbusds.openid.federation.sdk.entities.EntityConfiguration
	 * EntityConfiguration} and
	 * {@link com.nimbusds.openid.federation.sdk.entities.SubordinateStatement
	 * SubordinateStatement} values, {@code instantExp} should be set to the
	 * statement's {@code exp} claim (see
	 * {@link com.nimbusds.openid.federation.sdk.entities.EntityStatementClaimsSet#getExpirationTime()
	 * getExpirationTime()}), in the same way {@code iat} and {@code exp} bound
	 * the validity of an entity statement.
	 *
	 * @param key        The key. Must not be {@code null}.
	 * @param value      The value. Must not be {@code null}.
	 * @param instantExp The instant when the cache entry expires. Must not be
	 *                   {@code null}.
	 */
	void put(K key, V value, Date instantExp);
}
