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

package com.nimbusds.oauth2.sdk.device;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class UserCodeTest {


        @Test
        void valueConstructor() {

                String value = "abc";

                UserCode code = new UserCode(value);

                assertEquals(value, code.getValue());
                assertEquals(value, code.toString());
                assertEquals(UserCode.LETTER_CHAR_SET, code.getCharset());
                assertEquals("BC", code.getStrippedValue());
        }


        @Test
        void valueAndCharsetConstructor() {

                String value = "12345678";

                UserCode code = new UserCode(value, UserCode.DIGIT_CHAR_SET);

                assertEquals(value, code.getValue());
                assertEquals(value, code.toString());
                assertEquals(UserCode.DIGIT_CHAR_SET, code.getCharset());
                assertEquals("12345678", code.getStrippedValue());
        }


        @Test
        void emptyValue() {

                try {
                        new UserCode("");

                        fail("Failed to raise exception");

                } catch (IllegalArgumentException e) {

                        // ok
                }
        }


        @Test
        void equality() {

                UserCode c1 = new UserCode("abc", UserCode.LETTER_CHAR_SET);

                UserCode c2 = new UserCode("abc", UserCode.LETTER_CHAR_SET);

                assertEquals(c1, c2);
        }


        @Test
        void equalityStripped() {

                UserCode c1 = new UserCode("abc-def", UserCode.LETTER_CHAR_SET);

                UserCode c2 = new UserCode("1ABCDEF8", UserCode.LETTER_CHAR_SET);

                assertEquals(c1, c2);
        }


        @Test
        void inequality() {

                UserCode c1 = new UserCode("abc", UserCode.LETTER_CHAR_SET);

                UserCode c2 = new UserCode("def", UserCode.LETTER_CHAR_SET);

                assertNotEquals(c1, c2);
        }


        @Test
        void inequalityNull() {

                UserCode c1 = new UserCode("abc", UserCode.LETTER_CHAR_SET);

                assertNotEquals(null, c1);
        }


        @Test
        void testHashCode() {

                UserCode c1 = new UserCode("abc");

                UserCode c2 = new UserCode("abc");

                assertEquals(c1.hashCode(), c2.hashCode());
        }


        @Test
        void generation() {

                UserCode code = new UserCode();

                //		System.out.println("Random user code (default length): " + code);

                assertEquals(8 + 1, code.toString().length());
                assertEquals(8, code.getStrippedValue().length());
        }


        @Test
        void generationVarLengthAndCharset() {

                UserCode code = new UserCode(UserCode.DIGIT_CHAR_SET, 16);

                //		System.out.println("Random user code (16 char length): " + code);

                assertEquals(16 + 3, code.toString().length());
                assertEquals(16, code.getStrippedValue().length());
        }


        @Test
        void jsonValue() {

                UserCode code = new UserCode("abc");

                String json = code.toJSONString();

                //		System.out.println("\"user_code\":" + json);

                assertEquals("\"abc\"", json);
        }
}
