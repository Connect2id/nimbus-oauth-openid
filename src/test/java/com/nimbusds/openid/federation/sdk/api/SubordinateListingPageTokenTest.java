/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateListingPageTokenTest {


        @Test
        void valueAndEquality()
                throws Exception {

                SubordinateListingPageToken token = new SubordinateListingPageToken("page-2");
                assertEquals("page-2", token.getValue());
                assertEquals(new SubordinateListingPageToken("page-2"), token);
                
                assertEquals(new SubordinateListingPageToken("page-2").hashCode(),
                        token.hashCode());

                assertNotEquals(new SubordinateListingPageToken("page-3"), token);
                assertEquals(token, SubordinateListingPageToken.parse("page-2"));
        }


        @Test
        void rejectBlank() {

                try {
                        new SubordinateListingPageToken(" ");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseRejectsBlank() {

                try {
                        SubordinateListingPageToken.parse(" ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }
}
