/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk;


import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.State;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;


/**
 * Tests the general exception class.
 */
class GeneralExceptionTest {


        @Test
        void constructor1() {

                GeneralException e = new GeneralException("message");
                assertEquals("message", e.getMessage());

                assertNull(e.getErrorObject());
                assertNull(e.getClientID());
                assertNull(e.getRedirectionURI());
                assertNull(e.getState());
        }


        @Test
        void constructor2() {

                GeneralException e = new GeneralException("message", new IllegalArgumentException());
                assertEquals("message", e.getMessage());

                assertNull(e.getErrorObject());
                assertNull(e.getClientID());
                assertNull(e.getRedirectionURI());
                assertNull(e.getState());
        }


        @Test
        void constructor3() {

                GeneralException e = new GeneralException("message", OAuth2Error.INVALID_REQUEST, new IllegalArgumentException());
                assertEquals("message", e.getMessage());

                assertEquals(OAuth2Error.INVALID_REQUEST, e.getErrorObject());
                assertNull(e.getClientID());
                assertNull(e.getRedirectionURI());
                assertNull(e.getState());
        }


        @Test
        void constructor4()
                throws Exception {

                GeneralException e = new GeneralException(
                        "message",
                        OAuth2Error.INVALID_REQUEST,
                        new ClientID("abc"),
                        new URI("https://redirect.com"),
                        ResponseMode.QUERY,
                        new State("123"));

                assertEquals("message", e.getMessage());
                assertEquals(OAuth2Error.INVALID_REQUEST, e.getErrorObject());
                assertEquals("abc", e.getClientID().getValue());
                assertEquals("https://redirect.com", e.getRedirectionURI().toString());
                assertEquals(ResponseMode.QUERY, e.getResponseMode());
                assertEquals("123", e.getState().getValue());
        }


        @Test
        void constructor5()
                throws Exception {

                GeneralException e = new GeneralException(
                        "message",
                        OAuth2Error.INVALID_REQUEST,
                        new ClientID("abc"),
                        new URI("https://redirect.com"),
                        ResponseMode.FRAGMENT,
                        new State("123"),
                        new IllegalArgumentException());

                assertEquals("message", e.getMessage());
                assertEquals(OAuth2Error.INVALID_REQUEST, e.getErrorObject());
                assertEquals("abc", e.getClientID().getValue());
                assertEquals("https://redirect.com", e.getRedirectionURI().toString());
                assertEquals(ResponseMode.FRAGMENT, e.getResponseMode());
                assertEquals("123", e.getState().getValue());
        }


        @Test
        void errorObjectConstructor() {

                GeneralException e = new GeneralException(OAuth2Error.INVALID_GRANT.setDescription("Invalid code"));

                assertEquals("Invalid code", e.getMessage());
                assertEquals(OAuth2Error.INVALID_GRANT.getCode(), e.getErrorObject().getCode());
                assertEquals("Invalid code", e.getErrorObject().getDescription());
        }
}
