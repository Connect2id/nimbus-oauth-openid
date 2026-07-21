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

package com.nimbusds.openid.connect.sdk;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


/**
 * Tests the Display class.
 */
class DisplayTest {


        @Test
        void testToString() {

                assertEquals("page", Display.PAGE.toString());
                assertEquals("popup", Display.POPUP.toString());
                assertEquals("touch", Display.TOUCH.toString());
                assertEquals("wap", Display.WAP.toString());
        }


        @Test
        void testDefault() {

                assertEquals(Display.PAGE, Display.getDefault());
        }


        @Test
        void parsePage()
                throws Exception {

                assertEquals(Display.PAGE, Display.parse("page"));
        }


        @Test
        void parsePopup()
                throws Exception {

                assertEquals(Display.POPUP, Display.parse("popup"));
        }


        @Test
        void parseTouch()
                throws Exception {

                assertEquals(Display.TOUCH, Display.parse("touch"));
        }


        @Test
        void parseWap()
                throws Exception {

                assertEquals(Display.WAP, Display.parse("wap"));
        }


        @Test
        void parseNull()
                throws Exception {

                assertEquals(Display.PAGE, Display.parse(null));
        }


        @Test
        void parseEmptyString()
                throws Exception {

                assertEquals(Display.PAGE, Display.parse(""));
        }


        @Test
        void parseException() {

                try {
                        Display.parse("some-unsupported-display-type");

                        fail("Failed to throw parse exception");

                } catch (ParseException e) {
                        // ok
                }
        }
}