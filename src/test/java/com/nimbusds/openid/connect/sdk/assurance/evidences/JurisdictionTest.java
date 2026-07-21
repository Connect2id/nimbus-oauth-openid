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

package com.nimbusds.openid.connect.sdk.assurance.evidences;


import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class JurisdictionTest {


        @Test
        void equalityAndHashCode() {

                assertEquals(new Jurisdiction("Mars"), new Jurisdiction("Mars"));
                assertEquals(new Jurisdiction("Mars").hashCode(), new Jurisdiction("Mars").hashCode());
        }


        @Test
        void inequality() {

                assertNotSame(new Jurisdiction("Mars"), new Jurisdiction("Venus"));
                assertNotSame(new Jurisdiction("Mars").hashCode(), new Jurisdiction("Venus").hashCode());
        }


        @Test
        void rejectNull() {

                try {
                        new Jurisdiction(null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }
}
