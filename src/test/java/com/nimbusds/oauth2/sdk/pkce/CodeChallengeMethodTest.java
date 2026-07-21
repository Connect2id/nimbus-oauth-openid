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

package com.nimbusds.oauth2.sdk.pkce;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class CodeChallengeMethodTest {


        @Test
        void constants() {

                assertEquals("plain", CodeChallengeMethod.PLAIN.getValue());
                assertEquals("S256", CodeChallengeMethod.S256.getValue());
        }


        @Test
        void testDefault() {

                assertEquals(CodeChallengeMethod.PLAIN, CodeChallengeMethod.getDefault());
        }


        @Test
        void parse()
                throws Exception {

                assertEquals(CodeChallengeMethod.PLAIN, CodeChallengeMethod.parse("plain"));
                assertEquals(CodeChallengeMethod.S256, CodeChallengeMethod.parse("S256"));
                assertEquals(new CodeChallengeMethod("S512"), CodeChallengeMethod.parse("S512"));
        }


        @Test
        void parseEquality()
                throws Exception {

                assertSame(CodeChallengeMethod.parse("plain"), CodeChallengeMethod.PLAIN);
                assertSame(CodeChallengeMethod.parse("S256"), CodeChallengeMethod.S256);
        }


        @Test
        void parseNull() {
                try {
                        CodeChallengeMethod.parse("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal code challenge method: The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseEmpty() {
                try {
                        CodeChallengeMethod.parse("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal code challenge method: The value must not be null or blank", e.getMessage());
                }
        }
}
