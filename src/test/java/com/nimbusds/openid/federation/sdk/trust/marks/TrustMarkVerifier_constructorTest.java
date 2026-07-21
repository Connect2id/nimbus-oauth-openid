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

package com.nimbusds.openid.federation.sdk.trust.marks;

import com.nimbusds.oauth2.sdk.util.cache.Cache;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.CachingEntityConfigurationRetriever;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationRetriever;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.mock;


class TrustMarkVerifier_constructorTest {


        private static final class TestCache implements Cache<EntityID, EntityConfiguration> {


                private static final class Entry {


                        private final EntityConfiguration value;


                        private final Date instantExp;


                        private Entry(final EntityConfiguration value, final Date instantExp) {
                                this.value = value;
                                this.instantExp = instantExp;
                        }
                }


                private final Map<EntityID, Entry> entries = new HashMap<>();


                @Override
                public EntityConfiguration get(final EntityID key) {
                        Entry entry = entries.get(key);
                        if (entry == null) {
                                return null;
                        }
                        if (new Date().after(entry.instantExp)) {
                                return null;
                        }
                        return entry.value;
                }


                @Override
                public void put(final EntityID key,
                                final EntityConfiguration value,
                                final Date instantExp) {
                        entries.put(key, new Entry(value, instantExp));
                }
        }


        @Test
        void constructorWithoutCache() {

                EntityConfigurationRetriever retriever = mock(EntityConfigurationRetriever.class);
                new TrustMarkVerifier(retriever);
        }


        @Test
        void constructorWithCache() {

                EntityConfigurationRetriever retriever = mock(EntityConfigurationRetriever.class);
                new TrustMarkVerifier(new CachingEntityConfigurationRetriever(retriever, new TestCache()));
        }


        @Test
        void constructorWithVerifySettings() {

                EntityConfigurationRetriever retriever = mock(EntityConfigurationRetriever.class);
                new TrustMarkVerifier(retriever, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        @Test
        void nullVerifySettingsRejected() {

                EntityConfigurationRetriever retriever = mock(EntityConfigurationRetriever.class);

                try {
                        new TrustMarkVerifier(retriever, null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }


        @Test
        void nullRetrieverRejected() {

                try {
                        new TrustMarkVerifier(null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }
}
