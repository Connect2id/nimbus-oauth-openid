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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;


class VouchTypeTest {


        @Test
        void constants() {

                assertEquals("written_attestation", VouchType.WRITTEN_ATTESTATION.getValue());
                assertEquals("digital_attestation", VouchType.DIGITAL_ATTESTATION.getValue());
        }


        @Test
        void equalityAndHashCode() {

                assertEquals(VouchType.WRITTEN_ATTESTATION, new VouchType("written_attestation"));
                assertEquals(new VouchType("written_attestation").hashCode(), VouchType.WRITTEN_ATTESTATION.hashCode());
        }


        @Test
        void inequality() {

                assertNotSame(VouchType.WRITTEN_ATTESTATION, VouchType.DIGITAL_ATTESTATION);
                assertNotSame(VouchType.WRITTEN_ATTESTATION.hashCode(), VouchType.DIGITAL_ATTESTATION.hashCode());
        }
}
