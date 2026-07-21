/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2020, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.policy.constraints;


import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class EntityIDExactMatchTest {


        @Test
        void match() {

                assertTrue(new EntityIDExactMatch(new EntityID("https://example.com")).matches(new EntityID("https://example.com")));
        }


        @Test
        void noMatch() {

                assertFalse(new EntityIDExactMatch(new EntityID("https://example.com")).matches(new EntityID("https://example.org")));
        }


        @Test
        void notNull() {

                try {
                        new EntityIDExactMatch(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }
}
