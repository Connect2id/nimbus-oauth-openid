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

package com.nimbusds.oauth2.sdk;


import org.junit.jupiter.api.Test;

import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class ScopeTest {


        @Test
        void copyConstructor() {

                Scope scope = new Scope(Scope.parse("read write"));
                assertTrue(scope.contains("read"));
                assertTrue(scope.contains("write"));
                assertEquals(2, scope.size());
        }


        @Test
        void copyConstructorNull() {

                Scope scope = new Scope((Scope)null);
                assertTrue(scope.isEmpty());
        }


        @Test
        void varargConstructor() {

                Scope scope = new Scope(new Scope.Value("read"), new Scope.Value("write"));

                assertTrue(scope.contains(new Scope.Value("read")));
                assertTrue(scope.contains(new Scope.Value("write")));
                assertEquals(2, scope.size());
        }


        @Test
        void stringVarargConstructor() {

                Scope scope = new Scope("read", "write");

                assertTrue(scope.contains(new Scope.Value("read")));
                assertTrue(scope.contains(new Scope.Value("write")));
                assertEquals(2, scope.size());
        }


        @Test
        void run() {

                Scope scope = new Scope();

                scope.add(new Scope.Value("read"));
                scope.add(new Scope.Value("write"));

                assertTrue(scope.contains(new Scope.Value("read")));
                assertTrue(scope.contains("read"));
                assertTrue(scope.contains(new Scope.Value("write")));
                assertTrue(scope.contains("write"));
                assertEquals(2, scope.size());

                assertFalse(scope.contains(new Scope.Value("no-such-value")));
                assertFalse(scope.contains("no-such-value"));

                String out = scope.toString();

                //		System.out.println("Scope: " + out);

                assertEquals("read write", out);

                Scope scopeParsed = Scope.parse(out);

                assertTrue(scope.contains(new Scope.Value("read")));
                assertTrue(scope.contains(new Scope.Value("write")));
                assertEquals(2, scopeParsed.size());

                assertEquals(scope, scopeParsed);
        }


        @Test
        void listSerializationAndParsing() {

                Scope scope = Scope.parse("read write");

                List<String> list = scope.toStringList();

                assertEquals("read", list.get(0));
                assertEquals("write", list.get(1));
                assertEquals(2, list.size());

                assertEquals("read write", Scope.parse(list).toString());
        }


        @Test
        void inequality() {

                Scope s1 = Scope.parse("read");
                Scope s2 = Scope.parse("write");

                assertNotEquals(s1, s2);
        }


        @Test
        void parseNullString() {

                assertNull(Scope.parse((String)null));
        }


        @Test
        void parseNullCollection() {

                assertNull(Scope.parse((Collection<String>)null));
        }


        @Test
        void parseEmptyString() {

                Scope s = Scope.parse("");

                assertEquals(0, s.size());
        }


        @Test
        void addString() {

                Scope scope = new Scope();

                assertTrue(scope.add("openid"));
                assertTrue(scope.contains("openid"));
                assertEquals(1, scope.size());

                assertFalse(scope.add("openid"));
                assertTrue(scope.contains("openid"));
                assertEquals(1, scope.size());
        }


        @Test
        void parseCommaDelimitedNoLongerSupported() {

                Scope scope = Scope.parse("read,write,admin");

                assertTrue(scope.contains("read,write,admin"));
                assertEquals(1, scope.size());
        }
}
