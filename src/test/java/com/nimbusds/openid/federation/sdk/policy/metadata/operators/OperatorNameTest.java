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

package com.nimbusds.openid.federation.sdk.policy.metadata.operators;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class OperatorNameTest {


        @Test
        void constructor()
                throws Exception {

                OperatorName subsetOf = new OperatorName("subset_of");
                assertEquals("subset_of", subsetOf.getValue());
                assertEquals("subset_of", subsetOf.toString());

                assertEquals(subsetOf, new OperatorName("subset_of"));
                assertEquals(subsetOf.hashCode(), new OperatorName("subset_of").hashCode());

                assertEquals(subsetOf, OperatorName.parse(subsetOf.getValue()));
        }


        @Test
        void inequality() {

                assertNotSame(new OperatorName("value"), new OperatorName("VALUE"));
                assertNotSame(new OperatorName("value").hashCode(), new OperatorName("VALUE").hashCode());
        }


        @Test
        void emptyOperatorName() {

                try {
                        new OperatorName("");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseEmptyOperatorName() {

                try {
                        OperatorName.parse("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }
}
