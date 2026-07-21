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


import com.nimbusds.oauth2.sdk.id.ClientID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;


class DPoPIssuerTest {


        @Test
        void stringConstructor() {

                String value = "123";
                DPoPIssuer issuer = new DPoPIssuer(value);
                assertEquals(value, issuer.getValue());
        }


        @Test
        void clientIDConstructor() {

                ClientID clientID = new ClientID("123");
                DPoPIssuer issuer = new DPoPIssuer(clientID);
                assertEquals(clientID.getValue(), issuer.getValue());
        }


        @Test
        void equalityAndHashCode() {

                assertEquals(new DPoPIssuer("123"), new DPoPIssuer("123"));
                assertEquals(new DPoPIssuer("123").hashCode(), new DPoPIssuer("123").hashCode());
        }


        @Test
        void inequalityAndHashCode() {

                assertNotSame(new DPoPIssuer("123"), new DPoPIssuer("abc"));
                assertNotSame(new DPoPIssuer("123").hashCode(), new DPoPIssuer("abc").hashCode());
        }
}
