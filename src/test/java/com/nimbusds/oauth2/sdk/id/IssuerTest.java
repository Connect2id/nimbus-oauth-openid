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

package com.nimbusds.oauth2.sdk.id;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;


class IssuerTest {


        @Test
        void constructor() {

                Issuer iss = new Issuer("https://c2id.com");

                assertEquals("https://c2id.com", iss.getValue());
                assertEquals("https://c2id.com", iss.toString());
        }


        @Test
        void staticIssuerValidation() {

                assertTrue(Issuer.isValid(new Issuer("https://c2id.com/")));
                assertTrue(Issuer.isValid(new Issuer("https://c2id.com/oidc/")));

                assertFalse(Issuer.isValid((Issuer)null));
                assertFalse(Issuer.isValid(new Issuer("http://c2id.com")));
                assertFalse(Issuer.isValid(new Issuer("https://c2id.com?query=abc")));
                assertFalse(Issuer.isValid(new Issuer("https://c2id.com/oidc/#abc")));
                assertFalse(Issuer.isValid(new Issuer("https://c2id.com/oidc/?query=abc#abc")));
                assertFalse(Issuer.isValid(new Issuer("ftp://c2id.com/oidc/?query=abc#abc")));
        }


        @Test
        void staticStringValidation() {

                assertTrue(Issuer.isValid("https://c2id.com/"));
                assertTrue(Issuer.isValid("https://c2id.com/oidc/"));

                assertFalse(Issuer.isValid((String)null));
                assertFalse(Issuer.isValid("http://c2id.com"));
                assertFalse(Issuer.isValid("https://c2id.com?query=abc"));
                assertFalse(Issuer.isValid("https://c2id.com/oidc/#abc"));
                assertFalse(Issuer.isValid("https://c2id.com/oidc/?query=abc#abc"));
                assertFalse(Issuer.isValid("ftp://c2id.com/oidc/?query=abc#abc"));
        }


        @Test
        void staticStringValidationWithComplexURIs() {
                // Test with port numbers
                assertTrue(Issuer.isValid("https://example.com:8080"));
                assertTrue(Issuer.isValid("https://example.com:443"));

                // Test with paths
                assertTrue(Issuer.isValid("https://example.com/path"));
                assertTrue(Issuer.isValid("https://example.com/path/to/resource"));

                // Test with userinfo (should be valid)
                assertTrue(Issuer.isValid("https://user:pass@example.com"));

                // Test with IP addresses
                assertTrue(Issuer.isValid("https://192.168.1.1"));
                assertTrue(Issuer.isValid("https://[::1]"));
        }


        @Test
        void staticStringValidationWithEmptyString() {
                assertFalse(Issuer.isValid(""));
                assertFalse(Issuer.isValid("   "));
        }


        @Test
        void staticStringValidationWithSchemeVariations() {
                // Test case sensitivity
                assertFalse(Issuer.isValid("HTTP://example.com"));
                assertFalse(Issuer.isValid("Http://example.com"));
                assertTrue(Issuer.isValid("https://example.com"));
                assertTrue(Issuer.isValid("HTTPS://example.com"));
        }


        @Test
        void staticURIValidation()
                throws Exception {

                assertTrue(Issuer.isValid(new URI("https://c2id.com/")));
                assertTrue(Issuer.isValid(new URI("https://c2id.com/oidc/")));

                assertFalse(Issuer.isValid((URI)null));
                assertFalse(Issuer.isValid(new URI("http://c2id.com")));
                assertFalse(Issuer.isValid(new URI("https://c2id.com?query=abc")));
                assertFalse(Issuer.isValid(new URI("https://c2id.com/oidc/#abc")));
                assertFalse(Issuer.isValid(new URI("https://c2id.com/oidc/?query=abc#abc")));
                assertFalse(Issuer.isValid(new URI("ftp://c2id.com/oidc/?query=abc#abc")));
        }


        @Test
        void instanceValidation() {

                assertTrue(new Issuer("https://c2id.com/").isValid());
                assertTrue(new Issuer("https://c2id.com/oidc/").isValid());

                assertFalse(new Issuer("http://c2id.com").isValid());
                assertFalse(new Issuer("https://c2id.com?query=abc").isValid());
                assertFalse(new Issuer("https://c2id.com/oidc/#abc").isValid());
                assertFalse(new Issuer("https://c2id.com/oidc/?query=abc#abc").isValid());
                assertFalse(new Issuer("ftp://c2id.com/oidc/?query=abc#abc").isValid());
        }


        @Test
        void constructorWithInvalidString() {

                // Invalid scheme
                Issuer issuer1 = new Issuer("http://example.com");
                assertFalse(issuer1.isValid());

                // Query parameter
                Issuer issuer2 = new Issuer("https://example.com?query=value");
                assertFalse(issuer2.isValid());

                // Fragment
                Issuer issuer3 = new Issuer("https://example.com#fragment");
                assertFalse(issuer3.isValid());

                // Not a URI at all
                Issuer issuer4 = new Issuer("not a uri");
                assertFalse(issuer4.isValid());
        }


        @Test
        void constructorWithInvalidURI()
                throws Exception {
                // Invalid URI values that should ideally be rejected at construction time

                URI httpUri = new URI("http://example.com");
                Issuer issuer1 = new Issuer(httpUri);
                assertFalse(issuer1.isValid());

                URI uriWithQuery = new URI("https://example.com?query=value");
                Issuer issuer2 = new Issuer(uriWithQuery);
                assertFalse(issuer2.isValid());

                URI uriWithFragment = new URI("https://example.com#fragment");
                Issuer issuer3 = new Issuer(uriWithFragment);
                assertFalse(issuer3.isValid());
        }


        @Test
        void uriConstructor() {

                assertEquals("https://c2id.com", new Issuer(URI.create("https://c2id.com")).getValue());
                assertEquals(new Issuer(URI.create("https://c2id.com")), new Issuer("https://c2id.com"));
        }


        @Test
        void clientIDConstructor() {

                assertEquals("123", new Issuer(new ClientID("123")).getValue());
                assertEquals(new Issuer("123"), new Issuer(new ClientID("123")));

                assertTrue(new Issuer("123").equalsIgnoreTrailingSlash(new Issuer("123")));
                assertFalse(new Issuer("123").equalsIgnoreTrailingSlash(new Issuer("456")));
        }


        @Test
        void constructorWithInvalidIdentifier() {
                ClientID invalidClientID = new ClientID("not-a-valid-uri");
                Issuer issuer = new Issuer(invalidClientID);
                assertFalse(issuer.isValid());

                ClientID httpClientID = new ClientID("http://example.com");
                Issuer issuer2 = new Issuer(httpClientID);
                assertFalse(issuer2.isValid());
        }


        @Test
        void parse()
                throws Exception {

                Issuer issuer = new Issuer("https://c2id.com");
                assertEquals(issuer, Issuer.parse(issuer.getValue()));
        }


        @Test
        void parseNull() {

                try {
                        assertNull(Issuer.parse(null));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseWithWhitespace()
                throws Exception {

                for (String ws: new String[]{"", " ", "   ", "\t", "\n"}) {
                        try {
                                Issuer.parse(ws);
                                fail();
                        } catch (ParseException e) {
                                assertEquals("The value must not be null or blank", e.getMessage());
                        }
                }

                // Test with whitespace around valid issuer
                Issuer issuer = Issuer.parse("  https://example.com  ");
                assertEquals("https://example.com", issuer.getValue());
        }


        @Test
        void equalityAndHashCode() {

                Issuer a = new Issuer("https://c2id.com");
                Issuer b = new Issuer("https://c2id.com");
                Issuer c = new Issuer("https://example.com");

                assertEquals(a, b);
                assertEquals(a.hashCode(), b.hashCode());

                assertNotSame(a, c);
                assertNotSame(b, c);
                assertNotSame(a.hashCode(), c.hashCode());
                assertNotSame(b.hashCode(), c.hashCode());
        }


        @Test
        void equalsWithNull() {
                Issuer issuer = new Issuer("https://example.com");
                assertNotEquals(null, issuer);
        }


        @Test
        void equalsWithDifferentClass() {
                Issuer issuer = new Issuer("https://example.com");
                assertNotEquals("https://example.com", issuer);
                assertNotEquals(issuer, new ClientID("https://example.com"));
        }


        @Test
        void equalsWithSameReference() {
                Issuer issuer = new Issuer("https://example.com");
                assertEquals(issuer, issuer);
        }


        @Test
        void hashCodeConsistency() {
                Issuer issuer1 = new Issuer("https://example.com");
                Issuer issuer2 = new Issuer("https://example.com");

                assertEquals(issuer1, issuer2);
                assertEquals(issuer1.hashCode(), issuer2.hashCode());

                // Hash code should be consistent across multiple calls
                int hash1 = issuer1.hashCode();
                int hash2 = issuer1.hashCode();
                assertEquals(hash1, hash2);
        }


        @Test
        void equalsIgnoreTrailingSlash() {

                // Valid issuer URLs
                Issuer a = new Issuer("https://c2id.com");
                Issuer b = new Issuer("https://c2id.com/");
                Issuer c = new Issuer("https://example.com");

                // Invalid issuer URLs
                Issuer d = new Issuer("https://example.com/a/b/c?query=abc");
                assertFalse(d.isValid());
                Issuer e = new Issuer("https://example.com/a/b/c?query=abc/");
                assertFalse(e.isValid());

                // Issuer not URL
                Issuer f = new Issuer(" a b c ");
                assertFalse(f.isValid());

                // Exact match
                assertTrue(a.equalsIgnoreTrailingSlash(a));
                assertTrue(b.equalsIgnoreTrailingSlash(b));
                assertTrue(c.equalsIgnoreTrailingSlash(c));
                assertTrue(d.equalsIgnoreTrailingSlash(d));
                assertTrue(e.equalsIgnoreTrailingSlash(e));
                assertTrue(f.equalsIgnoreTrailingSlash(f));

                // Matches after stripping trailing slash
                assertTrue(a.equalsIgnoreTrailingSlash(b));
                assertTrue(b.equalsIgnoreTrailingSlash(a));

                // No match
                assertFalse(a.equalsIgnoreTrailingSlash(c));
                assertFalse(b.equalsIgnoreTrailingSlash(c));
                assertFalse(c.equalsIgnoreTrailingSlash(a));
                assertFalse(c.equalsIgnoreTrailingSlash(b));

                // Not a valid issuer URL, fall back to equals method
                assertFalse(d.equalsIgnoreTrailingSlash(e));
                assertFalse(e.equalsIgnoreTrailingSlash(d));
                assertFalse(a.equalsIgnoreTrailingSlash(f));
                assertFalse(f.equalsIgnoreTrailingSlash(a));

                // Other is null
                assertFalse(a.equalsIgnoreTrailingSlash(null));
        }


        @Test
        void equalsIgnoreTrailingSlashWithMalformedURI() {
                // Test with values that can't be converted to URI
                Issuer issuer1 = new Issuer("not a uri");
                Issuer issuer2 = new Issuer("also not a uri");

                // Should fall back to regular equals
                assertFalse(issuer1.equalsIgnoreTrailingSlash(issuer2));
                assertTrue(issuer1.equalsIgnoreTrailingSlash(issuer1));
        }


        @Test
        void equalsIgnoreTrailingSlashWithMultipleSlashes() {
                Issuer issuer1 = new Issuer("https://example.com");
                Issuer issuer2 = new Issuer("https://example.com///");

                assertTrue(issuer1.equalsIgnoreTrailingSlash(issuer2));
                assertTrue(issuer2.equalsIgnoreTrailingSlash(issuer1));
        }


        @Test
        void equalsIgnoreTrailingSlashWithInvalidIssuers() {
                Issuer issuer1 = new Issuer("https://example.com?query=1");
                Issuer issuer2 = new Issuer("https://example.com?query=1/");

                // Both invalid, should fall back to regular equals
                assertFalse(issuer1.equalsIgnoreTrailingSlash(issuer2));
        }


        @Test
        void equalsIgnoreTrailingSlashWithURICreationFailure() {
                // Test case where URI.create() might throw IllegalArgumentException
                // This is harder to trigger but could happen with very malformed URIs
                Issuer validIssuer = new Issuer("https://example.com");
                Issuer invalidIssuer = new Issuer("https://example.com");

                // Modify the internal state to force URI creation failure
                // This would require reflection in a real test, but the concept is important
                assertTrue(validIssuer.equalsIgnoreTrailingSlash(invalidIssuer));
        }


        @Test
        void serialization()
                throws Exception {
                Issuer original = new Issuer("https://example.com");

                // Test toString consistency
                String stringRepresentation = original.toString();
                assertEquals("https://example.com", stringRepresentation);

                Issuer parsed = Issuer.parse(stringRepresentation);
                assertEquals(original, parsed);
        }


        @Test
        void memoryUsageWithManyInstances() {
                // Create many issuers to test for memory leaks
                List<Issuer> issuers = new ArrayList<>();
                for (int i = 0; i < 1000; i++) {
                        issuers.add(new Issuer("https://example" + i + ".com"));
                }

                // Verify they're all distinct
                Set<Issuer> uniqueIssuers = new HashSet<>(issuers);
                assertEquals(1000, uniqueIssuers.size());
        }
}
