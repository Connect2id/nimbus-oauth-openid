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

package com.nimbusds.openid.connect.sdk.claims;


import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;


class GenderTest {


        @Test
        void constants() {

                assertEquals("female", Gender.FEMALE.getValue());
                assertEquals("male", Gender.MALE.getValue());
        }


        @Test
        void constructor() {

                String value = "x";
                Gender gender = new Gender(value);
                assertEquals(value, gender.getValue());
        }


        @Test
        void equality() {

                assertEquals(Gender.FEMALE, new Gender("female"));
                assertEquals(Gender.MALE, new Gender("male"));

                assertEquals(new Gender("female").hashCode(), Gender.FEMALE.hashCode());
                assertEquals(new Gender("male").hashCode(), Gender.MALE.hashCode());
        }


        @Test
        void inequality() {

                assertNotSame(Gender.MALE, Gender.FEMALE);
        }
}
