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

package com.nimbusds.openid.federation.sdk.trust;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;


public class InvalidTrustChainExceptionTest {


        @Test
        public void testStringConstructor() {

                String message = "Test";
                InvalidTrustChainException e = new InvalidTrustChainException(message);
                assertEquals(message, e.getMessage());
        }


        @Test
        public void testStringConstructor_null() {

                InvalidTrustChainException e = new InvalidTrustChainException(null);
                assertNull(e.getMessage());
        }


        @Test
        public void testStringAndCauseConstructor() {

                String message = "Test";
                Throwable cause = new Exception("Cause");
                InvalidTrustChainException e = new InvalidTrustChainException(message, cause);
                assertEquals(message, e.getMessage());
                assertEquals(cause, e.getCause());
        }


        @Test
        public void testStringAndCauseConstructor_null_null() {

                InvalidTrustChainException e = new InvalidTrustChainException(null, null);
                assertNull(e.getMessage());
                assertNull(e.getCause());
        }
}