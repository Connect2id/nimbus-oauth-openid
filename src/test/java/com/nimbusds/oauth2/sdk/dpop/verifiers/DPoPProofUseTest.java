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

package com.nimbusds.oauth2.sdk.dpop.verifiers;

import com.nimbusds.oauth2.sdk.id.JWTID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


class DPoPProofUseTest {


        @Test
        void constructorAndGetters_zeroMaxAge() {

                DPoPIssuer issuer = new DPoPIssuer("123");
                JWTID jti = new JWTID("ooc6kiL3");
                DPoPProofUse dPoPProofUse = new DPoPProofUse(issuer, jti, 0);
                assertEquals(issuer, dPoPProofUse.getIssuer());
                assertEquals(jti, dPoPProofUse.getJWTID());
                assertEquals(0, dPoPProofUse.getMaxAge());
        }


        @Test
        void constructorAndGetters_positiveMaxAge() {

                DPoPIssuer issuer = new DPoPIssuer("123");
                JWTID jti = new JWTID("ooc6kiL3");
                DPoPProofUse dPoPProofUse = new DPoPProofUse(issuer, jti, 1);
                assertEquals(issuer, dPoPProofUse.getIssuer());
                assertEquals(jti, dPoPProofUse.getJWTID());
                assertEquals(1, dPoPProofUse.getMaxAge());
        }


        @Test
        void rejectNegativeMaxAge() {
                DPoPIssuer issuer = new DPoPIssuer("123");
                JWTID jti = new JWTID("ooc6kiL3");
                try {
                        new DPoPProofUse(issuer, jti, -1);
                        fail();
                } catch (IllegalArgumentException ex) {
                        assertEquals("The DPoP proof max age must be non-negative", ex.getMessage());
                }
        }
}