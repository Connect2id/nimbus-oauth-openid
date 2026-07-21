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

package com.nimbusds.openid.federation.sdk.policy.constraints;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class EntityIDMatchTest {


        @Test
        void parseExactMatch()
                throws Exception {

                EntityIDMatch c = EntityIDMatch.parse("https://example.com/federation");

                assertInstanceOf(EntityIDExactMatch.class, c);
                EntityIDExactMatch exact = (EntityIDExactMatch)c;
                assertEquals("https://example.com/federation", exact.toString());
        }


        @Test
        void parseSubtreeMatch()
                throws Exception {

                EntityIDMatch c = EntityIDMatch.parse("https://.example.com/federation");

                assertInstanceOf(EntityIDSubtreeMatch.class, c);
                EntityIDSubtreeMatch subtree = (EntityIDSubtreeMatch)c;
                assertEquals("https://.example.com/federation", subtree.toString());
        }


        @Test
        void parseExceptionScheme() {

                try {
                        EntityIDMatch.parse("ftp://example.com");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The entity ID must be a URI with https or http scheme", e.getMessage());
                }
        }


        @Test
        void parseExceptionNoHost() {

                try {
                        EntityIDMatch.parse("https:///");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The entity ID must be a URI with authority (hostname)", e.getMessage());
                }
        }
}
