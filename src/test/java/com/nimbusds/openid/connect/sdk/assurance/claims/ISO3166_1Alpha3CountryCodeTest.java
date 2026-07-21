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

package com.nimbusds.openid.connect.sdk.assurance.claims;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class ISO3166_1Alpha3CountryCodeTest {


        @Test
        void constructor()
                throws Exception {

                ISO3166_1Alpha3CountryCode code = new ISO3166_1Alpha3CountryCode("SWE");
                assertEquals("SWE", code.getValue());

                code = ISO3166_1Alpha3CountryCode.parse(code.getValue());
                assertEquals("SWE", code.getValue());

                assertEquals(code, new ISO3166_1Alpha3CountryCode("SWE"));
                assertEquals(code, new ISO3166_1Alpha3CountryCode("swe"));
        }


        @Test
        void length() {

                try {
                        new ISO3166_1Alpha3CountryCode("A");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The ISO 3166-1 alpha-3 country code must be 3 letters", e.getMessage());
                }

                try {
                        new ISO3166_1Alpha3CountryCode("ABCD");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The ISO 3166-1 alpha-3 country code must be 3 letters", e.getMessage());
                }
        }


        @Test
        void parseExceptionIncorrectLength() {

                try {
                        ISO3166_1Alpha3CountryCode.parse("AB");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The ISO 3166-1 alpha-3 country code must be 3 letters", e.getMessage());
                }
        }


        @Test
        void parseExceptionNotLetters() {

                try {
                        ISO3166_1Alpha3CountryCode.parse("AB1");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The ISO 3166-1 alpha country code must consist of letters", e.getMessage());
                }
        }


        @Test
        void normalization() {

                assertEquals("SWE", new ISO3166_1Alpha3CountryCode("swe").getValue());
        }


        @Test
        void inequality() {

                assertNotEquals(new ISO3166_1Alpha3CountryCode("SWE"), new ISO3166_1Alpha3CountryCode("BUL"));
        }


        @Test
        void resources() {

                assertEquals("Bulgaria", ISO3166_1Alpha3CountryCode.BGR.getCountryName());
                assertEquals(ISO3166_1Alpha2CountryCode.BG, ISO3166_1Alpha3CountryCode.BGR.toAlpha2CountryCode());
        }


        @Test
        void resourcesInvalidCode() {

                assertNull(new ISO3166_1Alpha3CountryCode("XXX").getCountryName());
                assertNull(new ISO3166_1Alpha3CountryCode("XXX").toAlpha2CountryCode());
        }
}
