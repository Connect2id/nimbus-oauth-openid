/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2021, Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk.dpop.verifiers;


import com.nimbusds.oauth2.sdk.id.JWTID;
import com.nimbusds.oauth2.sdk.util.singleuse.AlreadyUsedException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.AbstractMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


public class DefaultDPoPSingleUseCheckerTest {


        DefaultDPoPSingleUseChecker checker;


        public static final long LIFETIME_SECONDS = 2;


        public static final long PURGE_INTERVAL_SECONDS = 3;


        @BeforeEach
        void setUp()
                throws Exception {

                checker = new DefaultDPoPSingleUseChecker(
                        LIFETIME_SECONDS,
                        PURGE_INTERVAL_SECONDS
                );
        }


        @AfterEach
        void tearDown()
                throws Exception {

                if (checker == null) {
                        return;
                }

                checker.shutdown();
        }


        @Test
        void run()
                throws Exception {

                assertEquals(0, checker.getCacheSize());

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                JWTID jti = new JWTID(12);

                Map.Entry<DPoPIssuer, JWTID> en = new AbstractMap.SimpleImmutableEntry<>(
                        issuer,
                        jti
                );

                checker.markAsUsed(en);

                assertEquals(1, checker.getCacheSize());

                // Replay
                try {
                        checker.markAsUsed(en);
                        fail();
                } catch (AlreadyUsedException e) {
                        assertEquals("Detected jti replay", e.getMessage());
                }

                Thread.sleep(PURGE_INTERVAL_SECONDS * 1000 * 2);

                assertEquals(0, checker.getCacheSize());

                checker.markAsUsed(en);

                assertEquals(1, checker.getCacheSize());

                // Replay
                try {
                        checker.markAsUsed(en);
                        fail();
                } catch (AlreadyUsedException e) {
                        assertEquals("Detected jti replay", e.getMessage());
                }
        }
}
