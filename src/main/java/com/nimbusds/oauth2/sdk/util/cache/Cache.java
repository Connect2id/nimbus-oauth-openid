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
 * Simple key-value cache with per-entry expiration.
 *
 * @param <K> The cache key type.
 * @param <V> The cache value type.
 */
public interface Cache<K, V> {


        /**
         * Returns the cached value for the specified key.
         * <p>Returns {@code null} if:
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
         * @param key        The key. Must not be {@code null}.
         * @param value      The value. Must not be {@code null}.
         * @param instantExp The instant when the cache entry expires. Must not be {@code null}.
         */
        void put(K key, V value, Date instantExp);
}
