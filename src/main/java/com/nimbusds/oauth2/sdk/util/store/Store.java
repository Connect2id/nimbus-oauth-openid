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

package com.nimbusds.oauth2.sdk.util.store;

/**
 * Simple key-value store.
 *
 * @param <K> The store key type.
 * @param <V> The store value type.
 */
public interface Store<K, V> {


        /**
         * Returns the stored value for the specified key, or {@code null} if no entry exists.
         *
         * @param key The key. Must not be {@code null}.
         *
         * @return The stored value, or {@code null} if not found.
         */
        V get(K key);


        /**
         * Puts a value into the store.
         *
         * @param key   The key. Must not be {@code null}.
         * @param value The value. Must not be {@code null}.
         */
        void put(K key, V value);
}
