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

import org.junit.Test;

import static org.junit.Assert.*;

public class InvalidDPoPNonceExceptionTest {

    @Test
    public void testWithMessageAndCause() {

        String message = "Invalid nonce";
        Throwable cause = new Throwable("nonce expired");
        InvalidDPoPNonceException exception = new InvalidDPoPNonceException(message, cause);
        assertEquals(message, exception.getMessage());
        assertEquals(cause, exception.getCause());
    }

    @Test
    public void testWithNullMessageAndNullCause() {

        InvalidDPoPNonceException exception = new InvalidDPoPNonceException(null, null);
        assertNull(exception.getMessage());
        assertNull(exception.getCause());
    }

    @Test
    public void testWithMessageAndNullCause() {

        String message = "Invalid nonce";
        InvalidDPoPNonceException exception = new InvalidDPoPNonceException(message, null);
        assertEquals(message, exception.getMessage());
        assertNull(exception.getCause());
    }

    @Test
    public void testWithNullMessageAndCause() {

        Throwable cause = new Throwable("nonce expired");
        InvalidDPoPNonceException exception = new InvalidDPoPNonceException(null, cause);
        assertNull(exception.getMessage());
        assertEquals(cause, exception.getCause());
    }

    @Test
    public void testIsInstanceOfInvalidDPoPProofException() {

        InvalidDPoPNonceException exception = new InvalidDPoPNonceException("msg", null);
        assertTrue(exception instanceof InvalidDPoPProofException);
    }
}