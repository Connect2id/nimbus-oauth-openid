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
import static org.junit.jupiter.api.Assertions.assertThrows;


class SubjectTypeTest {


        @Test
        void testToString() {

                assertEquals("pairwise", SubjectType.PAIRWISE.toString());
                assertEquals("public", SubjectType.PUBLIC.toString());
                assertEquals("ephemeral", SubjectType.EPHEMERAL.toString());
        }


        @Test
        void parse()
                throws Exception {

                assertEquals(SubjectType.PAIRWISE, SubjectType.parse("pairwise"));
                assertEquals(SubjectType.PUBLIC, SubjectType.parse("public"));
                assertEquals(SubjectType.EPHEMERAL, SubjectType.parse("ephemeral"));
        }


        @Test
        void parseExceptionNull() {
                assertThrows(ParseException.class, ()->
                        SubjectType.parse(null));
        }


        @Test
        void parseInvalidConstant() {
                assertThrows(ParseException.class, ()->
                        SubjectType.parse("abc"));
        }
}