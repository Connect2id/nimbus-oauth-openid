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

package com.nimbusds.openid.federation.sdk.trust.marks;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkID;
import junit.framework.TestCase;

public class TrustMarkIDTest extends TestCase {


        public void testLifeCycle() throws ParseException {

                String value = "tm-1";

                TrustMarkID id = new TrustMarkID(value);
                assertEquals(value, id.getValue());

                assertEquals(id, TrustMarkID.parse(id.getValue()));
                assertEquals(id, TrustMarkID.parseOptional(id.getValue()));

                assertEquals(id.hashCode(), TrustMarkID.parse(id.getValue()).hashCode());
                assertEquals(id.hashCode(), TrustMarkID.parseOptional(id.getValue()).hashCode());
        }


        public void testInequality() {

                assertNotSame(new TrustMarkID("tm-1"), new TrustMarkID("tm-2"));
                assertNotSame(new TrustMarkID("tm-1").hashCode(), new TrustMarkID("tm-2").hashCode());
        }


        public void testParse() throws ParseException {

                try {
                        TrustMarkID.parse(null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }

                try {
                        TrustMarkID.parse("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }

                try {
                        TrustMarkID.parse(" ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }

                assertEquals("tm-1", TrustMarkID.parse("tm-1").getValue());
        }


        public void testParseOptional() {

                assertNull(TrustMarkID.parseOptional(null));
                assertNull(TrustMarkID.parseOptional(""));
                assertNull(TrustMarkID.parseOptional(" "));

                assertEquals("tm-1", TrustMarkID.parseOptional("tm-1").getValue());
        }
}
