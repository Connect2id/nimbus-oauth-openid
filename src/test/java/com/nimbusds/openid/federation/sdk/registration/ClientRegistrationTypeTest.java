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

package com.nimbusds.openid.federation.sdk.registration;


import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;


public class ClientRegistrationTypeTest {


        @Test
        public void testConstants() {
		
		assertEquals("automatic", ClientRegistrationType.AUTOMATIC.getValue());
		assertEquals("explicit", ClientRegistrationType.EXPLICIT.getValue());
	}

        @Test
        public void testConstructor() {
		
		ClientRegistrationType federationType = new ClientRegistrationType("automatic");
		assertEquals("automatic", federationType.getValue());
		
		assertEquals(ClientRegistrationType.AUTOMATIC, federationType);
		assertEquals(ClientRegistrationType.AUTOMATIC.hashCode(), federationType.hashCode());
	}

        @Test
        public void testInequality() {

		assertNotEquals(ClientRegistrationType.AUTOMATIC, ClientRegistrationType.EXPLICIT);
		assertNotEquals(ClientRegistrationType.AUTOMATIC.hashCode(), ClientRegistrationType.EXPLICIT.hashCode());
	}
}
