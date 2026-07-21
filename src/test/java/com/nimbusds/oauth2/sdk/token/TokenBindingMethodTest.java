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

package com.nimbusds.oauth2.sdk.token;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;


class TokenBindingMethodTest {


        @Test
        void names() {

                assertEquals("MTLS", TokenBindingMethod.MTLS.name());
                assertEquals("DPOP", TokenBindingMethod.DPOP.name());
                assertEquals("RFC_8471", TokenBindingMethod.RFC_8471.name());

                assertEquals(3, TokenBindingMethod.values().length);
        }
}