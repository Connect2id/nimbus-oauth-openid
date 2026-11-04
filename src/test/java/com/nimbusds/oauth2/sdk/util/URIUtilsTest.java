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

package com.nimbusds.oauth2.sdk.util;


import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;

import static org.junit.jupiter.api.Assertions.*;


class URIUtilsTest {


        @Test
        void rfc9110EquivalentURIs() {

                // https://www.rfc-editor.org/info/rfc9110/#section-4.2.3
                //
                // The three URIs are equivalent:
                //   http://example.com:80/~smith/home.html
                //   http://EXAMPLE.com/%7Esmith/home.html
                //   http://EXAMPLE.com:/%7esmith/home.html

                URI u1 = URI.create("http://example.com:80/~smith/home.html");
                URI u2 = URI.create("http://EXAMPLE.com/%7Esmith/home.html");
                URI u3 = URI.create("http://EXAMPLE.com:/%7esmith/home.html");


                // Not equal as Java URI class
                assertNotEquals(u1, u2);
                assertNotEquals(u1, u3);

                // Equal as Java URI class
                assertEquals(u2, u3);
        }


        @Test
        void getBaseURISame() {

                String uriString = "http://client.example.com:8080/endpoints/openid/connect/cb";
                URI baseURI = URIUtils.getBaseURI(URI.create(uriString));
                assertEquals(uriString, baseURI.toString());
        }


        @Test
        void getBaseURISameEncodedPath() {

                String uriString = "http://client.example.com:8080/endpoints/openid/connect/some%20cb";
                URI baseURI = URIUtils.getBaseURI(URI.create(uriString));
                assertEquals(uriString, baseURI.toString());
        }


        @Test
        void getBaseURIPreservesEncodedReservedPathCharacter() {

                String baseURIString = "https://api.example.com/user/a%3Db";
                URI uri = URI.create(baseURIString + "?query=value#fragment");

                URI baseURI = URIUtils.getBaseURI(uri);

                assertEquals("https://api.example.com/user/a%3Db", baseURI.toString());
                assertEquals("/user/a=b", baseURI.getPath());
                assertEquals("/user/a%3Db", baseURI.getRawPath());
        }


        @Test
        void getBaseURIDoesNotDoubleEncodePath() {

                String uriString = "http://client.example.com:8080/endpoints/openid/connect/some%20cb";
                URI uri = URI.create(uriString);

                URI baseURI = URIUtils.getBaseURI(uri);

                assertEquals(uriString, baseURI.toString());
                assertEquals("/endpoints/openid/connect/some cb", baseURI.getPath());
                assertEquals("/endpoints/openid/connect/some%20cb", baseURI.getRawPath());
        }


        @Test
        void getBaseURIDropsUserInfo() {

                String uriString = "https://alice:secret@example.com:8443/path%20to%20cb?query=value";
                URI uri = URI.create(uriString);

                URI baseURI = URIUtils.getBaseURI(uri);

                assertEquals("https://example.com:8443/path%20to%20cb", baseURI.toString());
        }


        @Test
        void getBaseURISupportsIPv4Host() {

                String baseURIString = "https://127.0.0.1:8443/path%20to%20cb";
                URI uri = URI.create(baseURIString + "?query=value");

                URI baseURI = URIUtils.getBaseURI(uri);

                assertEquals(baseURIString, baseURI.toString());
        }


        @Test
        void getBaseURISupportsIPv6Host() {

                String baseURIString = "https://[::1]:8443/path%20to%20cb";
                URI uri = URI.create(baseURIString + "?query=value");

                URI baseURI = URIUtils.getBaseURI(uri);

                assertEquals(baseURIString, baseURI.toString());
        }


        @Test
        void getBaseURITrim()
                throws Exception {

                URI uri = new URI("http://client.example.com:8080/endpoints/openid/connect/cb?param1=one&param2=two");

                URI baseURI = URIUtils.getBaseURI(uri);

                assertEquals("http://client.example.com:8080/endpoints/openid/connect/cb", baseURI.toString());
        }


        @Test
        void removeTrailingSlash() {

                URI uri = URI.create("https://example.com/");

                assertEquals("https://example.com", URIUtils.removeTrailingSlash(uri).toString());
        }


        @Test
        void removeTrailingSlashNotFound() {

                URI uri = URI.create("https://example.com");

                assertEquals("https://example.com", URIUtils.removeTrailingSlash(uri).toString());
        }


        @Test
        void stripQueryString() {

                // Null safe
                assertNull(URIUtils.stripQueryString(null));

                URI out = URIUtils.stripQueryString(URI.create("https://client.example.com:8080/endpoints/openid/connect/cb?param1=one&param2=two#fragment"));
                assertEquals("https://client.example.com:8080/endpoints/openid/connect/cb#fragment", out.toString());

                out = URIUtils.stripQueryString(URI.create("https://c2id.com:8080/login?param1=one&param2=two"));
                assertEquals("https://c2id.com:8080/login", out.toString());
        }


        @Test
        void prependSlashIfMissing() {

                assertNull(URIUtils.prependLeadingSlashIfMissing(null));

                assertEquals("/", URIUtils.prependLeadingSlashIfMissing(""));
                assertEquals("/ ", URIUtils.prependLeadingSlashIfMissing(" "));
                assertEquals("/  ", URIUtils.prependLeadingSlashIfMissing("  "));

                assertEquals("/abc", URIUtils.prependLeadingSlashIfMissing("abc"));
                assertEquals("/abc/def", URIUtils.prependLeadingSlashIfMissing("abc/def"));

                assertEquals("/abc", URIUtils.prependLeadingSlashIfMissing("/abc"));
                assertEquals("/abc/def", URIUtils.prependLeadingSlashIfMissing("/abc/def"));
        }


        @Test
        void stringLeadingSlashIfPresent() {

                assertNull(URIUtils.stripLeadingSlashIfPresent(null));

                assertEquals("", URIUtils.stripLeadingSlashIfPresent(""));
                assertEquals(" ", URIUtils.stripLeadingSlashIfPresent(" "));
                assertEquals("  ", URIUtils.stripLeadingSlashIfPresent("  "));

                assertEquals("", URIUtils.stripLeadingSlashIfPresent("/"));
                assertEquals(" ", URIUtils.stripLeadingSlashIfPresent("/ "));
                assertEquals("  ", URIUtils.stripLeadingSlashIfPresent("/  "));

                assertEquals("abc", URIUtils.stripLeadingSlashIfPresent("/abc"));
                assertEquals("abc/def", URIUtils.stripLeadingSlashIfPresent("/abc/def"));

                assertEquals("abc", URIUtils.stripLeadingSlashIfPresent("//abc"));
                assertEquals("abc/def", URIUtils.stripLeadingSlashIfPresent("//abc/def"));

                assertEquals("abc", URIUtils.stripLeadingSlashIfPresent("///abc"));
                assertEquals("abc/def", URIUtils.stripLeadingSlashIfPresent("///abc/def"));

                assertEquals("abc", URIUtils.stripLeadingSlashIfPresent("abc"));
                assertEquals("abc/def", URIUtils.stripLeadingSlashIfPresent("abc/def"));
        }


        @Test
        void joinPathComponents() {

                assertNull(URIUtils.joinPathComponents(null, null));

                assertEquals("/", URIUtils.joinPathComponents("/", "/"));
                assertEquals("/", URIUtils.joinPathComponents("/", null));
                assertEquals("/", URIUtils.joinPathComponents(null, "/"));

                assertEquals("/abc", URIUtils.joinPathComponents("/abc", ""));
                assertEquals("abc", URIUtils.joinPathComponents("abc", ""));

                assertEquals("def/", URIUtils.joinPathComponents("", "def/"));
                assertEquals("def", URIUtils.joinPathComponents("", "def"));

                assertEquals("/abc/def", URIUtils.joinPathComponents("/abc", "/def"));
                assertEquals("abc/def", URIUtils.joinPathComponents("abc", "/def"));
                assertEquals("/abc/def", URIUtils.joinPathComponents("/abc", "def"));
                assertEquals("abc/def", URIUtils.joinPathComponents("abc", "def"));

                assertEquals("/abc/def/ghi", URIUtils.joinPathComponents("/abc", "/def/ghi"));
                assertEquals("abc/def/ghi", URIUtils.joinPathComponents("abc", "/def/ghi"));
                assertEquals("/abc/def/ghi", URIUtils.joinPathComponents("/abc", "def/ghi"));
                assertEquals("abc/def/ghi", URIUtils.joinPathComponents("abc", "def/ghi"));
        }


        @Test
        void prependPath() {

                assertNull(URIUtils.prependPath(null, "/"));
                assertNull(URIUtils.prependPath(null, null));

                URI uri = URI.create("https://c2id.com/abc/def");

                assertEquals(uri, URIUtils.prependPath(uri, null));

                assertEquals(uri, URIUtils.prependPath(uri, ""));
                assertEquals(uri, URIUtils.prependPath(uri, " "));
                assertEquals(uri, URIUtils.prependPath(uri, "  "));
                assertEquals(uri, URIUtils.prependPath(uri, "   "));

                assertEquals(uri, URIUtils.prependPath(uri, "/"));

                assertEquals(
                        URI.create("https://c2id.com/abc/def"),
                        URIUtils.prependPath(uri, "/")
                );

                assertEquals(
                        URI.create("https://c2id.com/xyz/abc/def"),
                        URIUtils.prependPath(uri, "/xyz/")
                );

                assertEquals(
                        URI.create("https://c2id.com/xyz/abc/def"),
                        URIUtils.prependPath(uri, "/xyz")
                );

                assertEquals(
                        URI.create("https://c2id.com/xyz/abc/def"),
                        URIUtils.prependPath(uri, "xyz")
                );

                assertEquals(
                        URI.create("https://c2id.com/.well-known/oauth-authorization-server/abc/def"),
                        URIUtils.prependPath(uri, "/.well-known/oauth-authorization-server")
                );

                assertEquals(
                        URI.create("https://c2id.com/.well-known/oauth-authorization-server/abc/def"),
                        URIUtils.prependPath(uri, ".well-known/oauth-authorization-server")
                );

                // special cases


                assertEquals(
                        URI.create("https://c2id.com/.well-known/oauth-authorization-server"),
                        URIUtils.prependPath(URI.create("https://c2id.com"),
                                             "/.well-known/oauth-authorization-server")
                );
                assertEquals(
                        URI.create("https://c2id.com/.well-known/oauth-authorization-server"),
                        URIUtils.prependPath(URI.create("https://c2id.com/"),
                                             "/.well-known/oauth-authorization-server")
                );
        }


        @Test
        void ensureSchemeIsHTTPS() {

                URIUtils.ensureSchemeIsHTTPS(null);
                URIUtils.ensureSchemeIsHTTPS(URI.create("https://example.com"));
                URIUtils.ensureSchemeIsHTTPS(URI.create("HTTPS://example.com"));

                String exceptionMessage = "The URI scheme must be https";

                try {
                        URIUtils.ensureSchemeIsHTTPS(URI.create("/about/profile"));
                        fail("Absolute URI");
                } catch (IllegalArgumentException e) {
                        assertEquals(exceptionMessage, e.getMessage());
                }

                try {
                        URIUtils.ensureSchemeIsHTTPS(URI.create("http://about/profile"));
                        fail("Scheme is http");
                } catch (IllegalArgumentException e) {
                        assertEquals(exceptionMessage, e.getMessage());
                }

                try {
                        URIUtils.ensureSchemeIsHTTPS(URI.create("ftp://about/profile"));
                        fail("Scheme is ftp");
                } catch (IllegalArgumentException e) {
                        assertEquals(exceptionMessage, e.getMessage());
                }
        }


        @Test
        void ensureSchemeIsHTTPSorHTTP() {

                URIUtils.ensureSchemeIsHTTPSorHTTP(null);
                URIUtils.ensureSchemeIsHTTPSorHTTP(URI.create("https://example.com"));
                URIUtils.ensureSchemeIsHTTPSorHTTP(URI.create("http://example.com"));
                URIUtils.ensureSchemeIsHTTPSorHTTP(URI.create("HTTPS://example.com"));
                URIUtils.ensureSchemeIsHTTPSorHTTP(URI.create("HTTP://example.com"));

                String exceptionMessage = "The URI scheme must be https or http";

                try {
                        URIUtils.ensureSchemeIsHTTPSorHTTP(URI.create("/about/profile"));
                        fail("Absolute URI");
                } catch (IllegalArgumentException e) {
                        assertEquals(exceptionMessage, e.getMessage());
                }

                try {
                        URIUtils.ensureSchemeIsHTTPSorHTTP(URI.create("ftp://about/profile"));
                        fail("Scheme is ftp");
                } catch (IllegalArgumentException e) {
                        assertEquals(exceptionMessage, e.getMessage());
                }
        }


        @Test
        void ensureSchemeIsNotProhibited() {

                URIUtils.ensureSchemeIsNotProhibited(null, null);
                URIUtils.ensureSchemeIsNotProhibited(null, new HashSet<>());
                URIUtils.ensureSchemeIsNotProhibited(URI.create("/about/profile"), null);
                URIUtils.ensureSchemeIsNotProhibited(URI.create("/about/profile"), new HashSet<>());

                URIUtils.ensureSchemeIsNotProhibited(URI.create("https://example.com/about/profile"), Collections.singleton("data"));
                URIUtils.ensureSchemeIsNotProhibited(URI.create("https://example.com/about/profile"), new HashSet<>(Arrays.asList("data", "javascript")));

                try {
                        URIUtils.ensureSchemeIsNotProhibited(URI.create("data://example.com/about/profile"), new HashSet<>(Arrays.asList("data", "javascript")));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The URI scheme data is prohibited", e.getMessage());
                }
        }


        @Test
        void ensureQueryIsNotProhibited() {

                URIUtils.ensureQueryIsNotProhibited(null, null);
                URIUtils.ensureQueryIsNotProhibited(null, new HashSet<>());
                URIUtils.ensureQueryIsNotProhibited(URI.create("https://rp.example.com/cb"), null);
                URIUtils.ensureQueryIsNotProhibited(URI.create("https://rp.example.com/cb"), new HashSet<>());

                URIUtils.ensureQueryIsNotProhibited(URI.create("https://rp.example.com/cb"), Collections.singleton("code"));
                URIUtils.ensureQueryIsNotProhibited(URI.create("https://rp.example.com/cb?app"), new HashSet<>(Arrays.asList("code", "state")));

                try {
                        URIUtils.ensureQueryIsNotProhibited(URI.create("https://rp.example.com/cb?state"), new HashSet<>(Arrays.asList("code", "state")));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The query parameter state is prohibited", e.getMessage());
                }
        }


        @Test
        void toStringList() {

                assertNull(URIUtils.toStringList(null));
                assertNull(URIUtils.toStringList(null, true));
                assertNull(URIUtils.toStringList(null, false));

                assertTrue(URIUtils.toStringList(Collections.emptyList()).isEmpty());
                assertTrue(URIUtils.toStringList(Collections.emptyList(), true).isEmpty());
                assertTrue(URIUtils.toStringList(Collections.emptyList(), false).isEmpty());

                assertEquals(
                        Arrays.asList("https://one.example.com", "https://two.example.com"),
                        URIUtils.toStringList(
                                Arrays.asList(URI.create("https://one.example.com"), URI.create("https://two.example.com")),
                                true
                        )
                );
                assertEquals(
                        Arrays.asList("https://one.example.com", "https://two.example.com"),
                        URIUtils.toStringList(
                                Arrays.asList(URI.create("https://one.example.com"), URI.create("https://two.example.com"))
                        )
                );
                assertEquals(
                        Arrays.asList("https://one.example.com", "https://two.example.com"),
                        URIUtils.toStringList(
                                Arrays.asList(URI.create("https://one.example.com"), URI.create("https://two.example.com")),
                                false
                        )
                );

                assertEquals(
                        Collections.singletonList("https://one.example.com"),
                        URIUtils.toStringList(
                                Arrays.asList(URI.create("https://one.example.com"), null)
                        )
                );

                assertEquals(
                        Collections.singletonList("https://one.example.com"),
                        URIUtils.toStringList(
                                Arrays.asList(URI.create("https://one.example.com"), null),
                                true
                        )
                );
                assertEquals(
                        Arrays.asList("https://one.example.com", null, "https://two.example.com"),
                        URIUtils.toStringList(
                                Arrays.asList(URI.create("https://one.example.com"), null, URI.create("https://two.example.com")),
                                false
                        )
                );
        }


        @Test
        void isLocalhost() {

                assertFalse(URIUtils.isLocalHost(URI.create("https:///path")));
                assertFalse(URIUtils.isLocalHost(URI.create("https://c2id.com/path")));
                assertFalse(URIUtils.isLocalHost(URI.create("https://192.168.0.1/path")));

                assertTrue(URIUtils.isLocalHost(URI.create("http://localhost")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://localhost:0")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://localhost:8888")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://localhost/path")));

                assertTrue(URIUtils.isLocalHost(URI.create("http://127.0.0.1")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://127.0.0.1:0")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://127.0.0.1:8888")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://127.0.0.1/path")));

                assertTrue(URIUtils.isLocalHost(URI.create("http://[::1]")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://[::1]:0")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://[::1]:8888")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://[::1]/path")));

                assertTrue(URIUtils.isLocalHost(URI.create("http://[0:0:0:0:0:0:0:1]")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://[0:0:0:0:0:0:0:1]:0")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://[0:0:0:0:0:0:0:1]:8888")));
                assertTrue(URIUtils.isLocalHost(URI.create("http://[0:0:0:0:0:0:0:1]/path")));
        }
}
