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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;


class ActionTypeTest {


        @Test
        void constants() {

                assertEquals("CHECK", ActionType.CHECK.name());
                assertEquals("MODIFY", ActionType.MODIFY.name());
                assertEquals(2, ActionType.values().length);
        }


        @Test
        void bothConstant() {

                assertTrue(ActionType.BOTH.contains(ActionType.CHECK));
                assertTrue(ActionType.BOTH.contains(ActionType.MODIFY));
                assertEquals(2, ActionType.BOTH.size());
        }
}
