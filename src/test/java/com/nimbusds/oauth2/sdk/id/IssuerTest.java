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


import java.net.URI;
import java.net.URISyntaxException;

import junit.framework.TestCase;


public class IssuerTest extends TestCase {


	public void testConstructor() {

		Issuer iss = new Issuer("https://c2id.com");

		assertEquals("https://c2id.com", iss.getValue());
		assertEquals("https://c2id.com", iss.toString());
	}


	public void testStaticStringValidationMethods() {

		assertTrue(Issuer.isValid("https://c2id.com/"));
		assertTrue(Issuer.isValid("https://c2id.com/oidc/"));

		assertFalse(Issuer.isValid((String)null));
		assertFalse(Issuer.isValid("http://c2id.com"));
		assertFalse(Issuer.isValid("https://c2id.com?query=abc"));
		assertFalse(Issuer.isValid("https://c2id.com/oidc/#abc"));
		assertFalse(Issuer.isValid("https://c2id.com/oidc/?query=abc#abc"));
		assertFalse(Issuer.isValid("ftp://c2id.com/oidc/?query=abc#abc"));
	}


	public void testStaticIssuerValidationMethods() {

		assertTrue(Issuer.isValid(new Issuer("https://c2id.com/")));
		assertTrue(Issuer.isValid(new Issuer("https://c2id.com/oidc/")));

		assertFalse(Issuer.isValid((Issuer)null));
		assertFalse(Issuer.isValid(new Issuer("http://c2id.com")));
		assertFalse(Issuer.isValid(new Issuer("https://c2id.com?query=abc")));
		assertFalse(Issuer.isValid(new Issuer("https://c2id.com/oidc/#abc")));
		assertFalse(Issuer.isValid(new Issuer("https://c2id.com/oidc/?query=abc#abc")));
		assertFalse(Issuer.isValid(new Issuer("ftp://c2id.com/oidc/?query=abc#abc")));
	}


	public void testStaticURIValidationMethods()
		throws URISyntaxException {

		assertTrue(Issuer.isValid(new URI("https://c2id.com/")));
		assertTrue(Issuer.isValid(new URI("https://c2id.com/oidc/")));

		assertFalse(Issuer.isValid((URI)null));
		assertFalse(Issuer.isValid(new URI("http://c2id.com")));
		assertFalse(Issuer.isValid(new URI("https://c2id.com?query=abc")));
		assertFalse(Issuer.isValid(new URI("https://c2id.com/oidc/#abc")));
		assertFalse(Issuer.isValid(new URI("https://c2id.com/oidc/?query=abc#abc")));
		assertFalse(Issuer.isValid(new URI("ftp://c2id.com/oidc/?query=abc#abc")));
	}


	public void testInstanceValidation() {

		assertTrue(new Issuer("https://c2id.com/").isValid());
		assertTrue(new Issuer("https://c2id.com/oidc/").isValid());

		assertFalse(new Issuer("http://c2id.com").isValid());
		assertFalse(new Issuer("https://c2id.com?query=abc").isValid());
		assertFalse(new Issuer("https://c2id.com/oidc/#abc").isValid());
		assertFalse(new Issuer("https://c2id.com/oidc/?query=abc#abc").isValid());
		assertFalse(new Issuer("ftp://c2id.com/oidc/?query=abc#abc").isValid());
	}


	public void testURIConstructor() {

		assertEquals("https://c2id.com", new Issuer(URI.create("https://c2id.com")).getValue());
		assertEquals(new Issuer(URI.create("https://c2id.com")), new Issuer("https://c2id.com"));
	}


	public void testClientIDConstructor() {

		assertEquals("123", new Issuer(new ClientID("123")).getValue());
		assertEquals(new Issuer("123"), new Issuer(new ClientID("123")));

		assertTrue(new Issuer("123").equalsIgnoreTrailingSlash(new Issuer("123")));
		assertFalse(new Issuer("123").equalsIgnoreTrailingSlash(new Issuer("456")));
	}
	
	
	public void testParse() {
		
		Issuer issuer = new Issuer("https://c2id.com");
		assertEquals(issuer, Issuer.parse(issuer.getValue()));
	}
	
	
	public void testParseNull() {
		
		assertNull(Issuer.parse(null));
	}
	
	
	public void testParseBlank() {
		
		assertNull(Issuer.parse(" "));
	}
	
	
	public void testEqualityAndHashCode() {
		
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


	public void testEqualsIgnoreTrailingSlash() {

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
}
