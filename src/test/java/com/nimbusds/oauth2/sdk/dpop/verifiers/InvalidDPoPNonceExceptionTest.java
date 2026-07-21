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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class InvalidDPoPNonceExceptionTest {


        @Test
        void withMessageAndCause() {

                String message = "Invalid nonce";
                Throwable cause = new Throwable("nonce expired");
                InvalidDPoPNonceException exception = new InvalidDPoPNonceException(message, cause);
                assertEquals(message, exception.getMessage());
                assertEquals(cause, exception.getCause());
        }


        @Test
        void withNullMessageAndNullCause() {

                InvalidDPoPNonceException exception = new InvalidDPoPNonceException(null, null);
                assertNull(exception.getMessage());
                assertNull(exception.getCause());
        }


        @Test
        void withMessageAndNullCause() {

                String message = "Invalid nonce";
                InvalidDPoPNonceException exception = new InvalidDPoPNonceException(message, null);
                assertEquals(message, exception.getMessage());
                assertNull(exception.getCause());
        }


        @Test
        void withNullMessageAndCause() {

                Throwable cause = new Throwable("nonce expired");
                InvalidDPoPNonceException exception = new InvalidDPoPNonceException(null, cause);
                assertNull(exception.getMessage());
                assertEquals(cause, exception.getCause());
        }


        @Test
        void isInstanceOfInvalidDPoPProofException() {

                InvalidDPoPNonceException exception = new InvalidDPoPNonceException("msg", null);
                assertInstanceOf(InvalidDPoPProofException.class, exception);
        }
}