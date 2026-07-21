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


class ISO3166_1Alpha2CountryCodeTest {


        @Test
        void constructor()
                throws Exception {

                ISO3166_1Alpha2CountryCode code = new ISO3166_1Alpha2CountryCode("BG");
                assertEquals("BG", code.getValue());

                code = ISO3166_1Alpha2CountryCode.parse(code.getValue());
                assertEquals("BG", code.getValue());

                assertEquals(code, new ISO3166_1Alpha2CountryCode("BG"));
                assertEquals(code, new ISO3166_1Alpha2CountryCode("bg"));
        }


        @Test
        void length() {

                try {
                        new ISO3166_1Alpha2CountryCode("A");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The ISO 3166-1 alpha-2 country code must be 2 letters", e.getMessage());
                }

                try {
                        new ISO3166_1Alpha2CountryCode("ABD");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The ISO 3166-1 alpha-2 country code must be 2 letters", e.getMessage());
                }
        }


        @Test
        void parseExceptionIncorrectLength() {

                try {
                        ISO3166_1Alpha2CountryCode.parse("ABC");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The ISO 3166-1 alpha-2 country code must be 2 letters", e.getMessage());
                }
        }


        @Test
        void parseExceptionNotLetters() {

                try {
                        ISO3166_1Alpha2CountryCode.parse("A1");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The ISO 3166-1 alpha country code must consist of letters", e.getMessage());
                }
        }


        @Test
        void normalization() {

                assertEquals("BG", new ISO3166_1Alpha2CountryCode("bg").getValue());
        }


        @Test
        void inequality() {

                assertNotEquals(new ISO3166_1Alpha2CountryCode("BG"), new ISO3166_1Alpha2CountryCode("GB"));
        }


        @Test
        void resources() {

                assertEquals("Bulgaria", ISO3166_1Alpha2CountryCode.BG.getCountryName());
                assertEquals(ISO3166_1Alpha3CountryCode.BGR, ISO3166_1Alpha2CountryCode.BG.toAlpha3CountryCode());
        }


        @Test
        void resourcesInvalidCode() {

                assertNull(new ISO3166_1Alpha2CountryCode("XX").getCountryName());
                assertNull(new ISO3166_1Alpha2CountryCode("XX").toAlpha3CountryCode());
        }
}
