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

package com.nimbusds.oauth2.sdk.util;

import org.junit.jupiter.api.Test;

import java.io.Serializable;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.fail;

class PairTest {


	@Test
	void use() {

                String left = "one";
                Number right = 1;

                Pair<String, Number> pair = new Pair<>(left, right);
                assertEquals(left, pair.getLeft());
                assertEquals(right, pair.getRight());

                // Equality and hashCode are bidirectional
                assertEquals(pair, new Pair<>(left, right));
                assertEquals(pair.hashCode(), new Pair<>(left, right).hashCode());

                assertEquals(pair, new Pair<>(right, left));
                assertEquals(pair.hashCode(), new Pair<>(right, left).hashCode());

		assertInstanceOf(Serializable.class, pair);

                assertEquals("{one,1}", pair.toString());
        }


	@Test
	void leftMustNotBeNull() {
                try {
                        new Pair<String, Number>(null, 1);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


	@Test
	void rightMustNotBeNull() {
                try {
                        new Pair<String, Number>("one", null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }

	@Test
	void inequality() {

                Pair<String, Integer> p1 = new Pair<>("one", 1);
                Pair<String, Integer> p2 = new Pair<>("two", 2);

                assertNotSame(p1, p2);
                assertNotSame(p1.hashCode(), p2.hashCode());
        }
}
