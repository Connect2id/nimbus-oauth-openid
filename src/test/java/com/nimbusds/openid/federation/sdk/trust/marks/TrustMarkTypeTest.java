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
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.fail;


class TrustMarkTypeTest {


	@Test
	void lifeCycle() throws Exception {

                String value = "tm-1";

                TrustMarkType tmType = new TrustMarkType(value);
                assertEquals(value, tmType.getValue());

                assertEquals(tmType, TrustMarkType.parse(tmType.getValue()));
                assertEquals(tmType, TrustMarkType.parseOptional(tmType.getValue()));

                assertEquals(tmType.hashCode(), TrustMarkType.parse(tmType.getValue()).hashCode());
                assertEquals(tmType.hashCode(), TrustMarkType.parseOptional(tmType.getValue()).hashCode());
        }


	@Test
	void inequality() {

                assertNotSame(new TrustMarkType("tm-1"), new TrustMarkType("tm-2"));
                assertNotSame(new TrustMarkType("tm-1").hashCode(), new TrustMarkType("tm-2").hashCode());
        }


	@Test
	void parse() throws Exception {

                try {
                        TrustMarkType.parse(null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }

                try {
                        TrustMarkType.parse("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }

                try {
                        TrustMarkType.parse(" ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }

                assertEquals("tm-1", TrustMarkType.parse("tm-1").getValue());
        }


	@Test
	void parseOptional() {

                assertNull(TrustMarkType.parseOptional(null));
                assertNull(TrustMarkType.parseOptional(""));
                assertNull(TrustMarkType.parseOptional(" "));

                assertEquals("tm-1", TrustMarkType.parseOptional("tm-1").getValue());
        }
}
