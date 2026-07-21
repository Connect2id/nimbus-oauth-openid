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


import com.nimbusds.openid.connect.sdk.OIDCResponseTypeValue;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class ResponseTypeTest {


        @Test
        void constants() {

                // OAuth 2.0
                assertEquals(ResponseType.CODE, new ResponseType("code"));
                assertEquals(ResponseType.TOKEN, new ResponseType("token"));

                // OpenID Connect implicit
                assertEquals(ResponseType.IDTOKEN_TOKEN, new ResponseType("id_token", "token"));
                assertEquals(ResponseType.IDTOKEN, new ResponseType("id_token"));

                // OpenID Connect hybrid
                assertEquals(ResponseType.CODE_IDTOKEN, new ResponseType("code", "id_token"));
                assertEquals(ResponseType.CODE_IDTOKEN_TOKEN, new ResponseType("code", "id_token", "token"));
                assertEquals(ResponseType.CODE_TOKEN, new ResponseType("code", "token"));
        }


        @Test
        void constantsAreNotModifiable() {

                for (ResponseType rt: Arrays.asList(
                        ResponseType.CODE,
                        ResponseType.TOKEN,
                        ResponseType.IDTOKEN_TOKEN,
                        ResponseType.IDTOKEN,
                        ResponseType.CODE_IDTOKEN,
                        ResponseType.CODE_IDTOKEN_TOKEN,
                        ResponseType.CODE_TOKEN
                )) {
                        try {
                                rt.add(ResponseType.Value.CODE);
                                fail();
                        } catch (UnsupportedOperationException e) {
                                assertNull(e.getMessage());
                        }

                        try {
                                rt.remove(ResponseType.Value.CODE);
                                fail();
                        } catch (UnsupportedOperationException e) {
                                assertNull(e.getMessage());
                        }

                        try {
                                rt.clear();
                                fail();
                        } catch (UnsupportedOperationException e) {
                                assertNull(e.getMessage());
                        }

                        try {
                                rt.removeAll(Collections.singleton(ResponseType.Value.CODE));
                                fail();
                        } catch (UnsupportedOperationException e) {
                                assertNull(e.getMessage());
                        }

                        try {
                                rt.add(ResponseType.Value.CODE);
                                fail();
                        } catch (UnsupportedOperationException e) {
                                assertNull(e.getMessage());
                        }

                        try {
                                rt.retainAll(Collections.singleton(ResponseType.Value.CODE));
                                fail();
                        } catch (UnsupportedOperationException e) {
                                assertNull(e.getMessage());
                        }
                }
        }


        @Test
        void valueConstants() {

                assertEquals("code", ResponseType.Value.CODE.toString());
                assertEquals("token", ResponseType.Value.TOKEN.toString());
        }


        @Test
        void varargConstructor() {

                ResponseType rt = new ResponseType(ResponseType.Value.CODE, OIDCResponseTypeValue.ID_TOKEN);

                assertTrue(rt.contains(ResponseType.Value.CODE));
                assertTrue(rt.contains("code"));
                assertTrue(rt.contains(OIDCResponseTypeValue.ID_TOKEN));
                assertTrue(rt.contains("id_token"));
                assertEquals(2, rt.size());

                assertFalse(rt.contains(ResponseType.Value.TOKEN));
                assertFalse(rt.contains("token"));
        }


        @Test
        void stringVarargConstructor() {

                ResponseType rt = new ResponseType("code", "id_token");

                assertTrue(rt.contains(ResponseType.Value.CODE));
                assertTrue(rt.contains(OIDCResponseTypeValue.ID_TOKEN));
                assertEquals(2, rt.size());
        }


        @Test
        void stringVarargConstructorNull() {

                try {
                        new ResponseType((String)null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void codeFlowDetection() {

                assertTrue(new ResponseType("code").impliesCodeFlow());
                assertFalse(new ResponseType("token").impliesCodeFlow());
                assertFalse(new ResponseType("code", "token").impliesCodeFlow());
                assertFalse(new ResponseType("code", "id_token", "token").impliesCodeFlow());
                assertFalse(new ResponseType("token", "id_token").impliesCodeFlow());
                assertFalse(new ResponseType("code", "id_token").impliesCodeFlow());
                assertFalse(new ResponseType("id_token").impliesCodeFlow());
        }


        @Test
        void implicitFlowDetection() {

                assertFalse(new ResponseType("code").impliesImplicitFlow());
                assertTrue(new ResponseType("token").impliesImplicitFlow());
                assertFalse(new ResponseType("code", "token").impliesImplicitFlow());
                assertFalse(new ResponseType("code", "id_token", "token").impliesImplicitFlow());
                assertTrue(new ResponseType("token", "id_token").impliesImplicitFlow());
                assertFalse(new ResponseType("code", "id_token").impliesImplicitFlow());
                assertTrue(new ResponseType("id_token").impliesImplicitFlow());
        }


        @Test
        void hybridFlowDetection() {

                assertFalse(new ResponseType("code").impliesHybridFlow());
                assertFalse(new ResponseType("token").impliesHybridFlow());
                assertTrue(new ResponseType("code", "token").impliesHybridFlow());
                assertTrue(new ResponseType("code", "id_token", "token").impliesHybridFlow());
                assertFalse(new ResponseType("token", "id_token").impliesHybridFlow());
                assertTrue(new ResponseType("code", "id_token").impliesHybridFlow());
                assertFalse(new ResponseType("id_token").impliesHybridFlow());
        }


        @Test
        void serializeAndParse()
                throws Exception {

                ResponseType rt = new ResponseType();
                rt.add(ResponseType.Value.CODE);
                rt.add(new ResponseType.Value("id_token"));

                rt = ResponseType.parse(rt.toString());

                assertTrue(rt.contains(ResponseType.Value.CODE));
                assertTrue(rt.contains(new ResponseType.Value("id_token")));
                assertEquals(2, rt.size());
        }


        @Test
        void parseNull() {

                try {
                        ResponseType.parse(null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Null or empty response type string", e.getMessage());
                }
        }


        @Test
        void parseEmptyString() {

                try {
                        ResponseType.parse(" ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Null or empty response type string", e.getMessage());
                }
        }


        @Test
        void contains() {

                List<ResponseType> rtList = new ArrayList<>();

                ResponseType rt1 = new ResponseType();
                rt1.add(ResponseType.Value.CODE);
                rtList.add(rt1);

                ResponseType rt2 = new ResponseType();
                rt2.add(ResponseType.Value.TOKEN);
                rt2.add(OIDCResponseTypeValue.ID_TOKEN);
                rtList.add(rt2);

                assertEquals(2, rtList.size());

                rt1 = new ResponseType();
                rt1.add(ResponseType.Value.CODE);
                rtList.add(rt1);
                assertTrue(rtList.contains(rt1));

                rt2 = new ResponseType();
                rt2.add(ResponseType.Value.TOKEN);
                rt2.add(OIDCResponseTypeValue.ID_TOKEN);
                rtList.add(rt2);
                assertTrue(rtList.contains(rt2));

                ResponseType rt3 = new ResponseType();
                rt3.add(OIDCResponseTypeValue.ID_TOKEN);

                assertFalse(rtList.contains(rt3));
        }


        @Test
        void valueComparison() {

                assertEquals(ResponseType.Value.CODE, new ResponseType.Value("code"));
        }


        @Test
        void multipleEquality()
                throws Exception {

                assertEquals(ResponseType.parse("code id_token"), ResponseType.parse("id_token code"));
        }
}
