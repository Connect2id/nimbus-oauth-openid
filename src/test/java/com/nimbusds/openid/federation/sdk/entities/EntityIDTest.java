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

package com.nimbusds.openid.federation.sdk.entities;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.Test;

import java.net.URI;
import java.net.URISyntaxException;

import static org.junit.Assert.*;

public class EntityIDTest {

	@Test
	public void testURIConstructor() {

		URI uri = URI.create("https://c2id.com");
		EntityID entityID = new EntityID(uri);
		assertEquals(uri.toString(), entityID.getValue());
		assertEquals(uri, entityID.toURI());
	}

	@Test
	public void testIssuerConstructor() {

		URI uri = URI.create("https://c2id.com");
		Issuer issuer = new Issuer(uri);
		EntityID entityID = new EntityID(issuer);
		assertEquals(issuer.getValue(), entityID.getValue());
		assertEquals(uri, entityID.toURI());
		assertEquals(issuer, entityID.toIssuer());
	}

	@Test
	public void testSubjectConstructor() {

		URI uri = URI.create("https://c2id.com");
		Subject subject = new Subject(uri.toString());
		EntityID entityID = new EntityID(subject);
		assertEquals(subject.getValue(), entityID.getValue());
		assertEquals(uri, entityID.toURI());
		assertEquals(subject, entityID.toSubject());
	}

	@Test
	public void testClientIDConstructor() {

		ClientID clientID = new ClientID("https://c2id.com");
		EntityID entityID = new EntityID(clientID);
		assertEquals(clientID, entityID.toClientID());
	}

	@Test
	public void testStringConstructor() {

		String value = "https://c2id.com";

		EntityID id = new EntityID(value);
		assertEquals(value, id.getValue());
		assertEquals(value, id.toURI().toString());

		assertEquals(id, new EntityID(value));
		assertEquals(id.hashCode(), new EntityID(value).hashCode());

		assertNotSame(id, new EntityID("https://op.example.com"));
	}

	@Test
	public void testStringConstructor_trimSpaces() {

		String value = " https://c2id.com ";

		EntityID id = new EntityID(value);
		assertEquals(value.trim(), id.getValue());
		assertEquals(value.trim(), id.toURI().toString());

		assertEquals(id, new EntityID(value));
		assertEquals(id.hashCode(), new EntityID(value).hashCode());

		assertNotSame(id, new EntityID("https://op.example.com"));
	}

	@Test
	public void testEquals() {

		EntityID id = new EntityID("https://c2id.com");

		assertTrue(id.equals(new EntityID("https://c2id.com")));
		assertFalse(id.equals(new EntityID("https://op.example.com")));
		assertFalse(id.equals(null));
		assertFalse(id.equals("https://c2id.com"));
		assertTrue(id.equals(id));
	}

	@Test
	public void testNotURI() {

		try {
			new EntityID("a b c");
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The entity ID must be a URI", e.getMessage());
			assertEquals("Illegal character in path at index 1: a b c", e.getCause().getMessage());
		}
	}

	@Test
	public void testURISchemeNotHTTPS_HTTP() {

		try {
			new EntityID("ftp://example.com");
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The entity ID must be a URI with https or http scheme", e.getMessage());
		}
	}

	@Test
	public void testURISchemeMissingAuthority() {

		try {
			new EntityID("https:///");
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The entity ID must be a URI with authority (hostname)", e.getMessage());
		}
	}

	@Test
	public void testParseFromStringNotURI() {

		try {
			EntityID.parse("a b c");
			fail();
		} catch (ParseException e) {
			assertEquals("The entity ID must be a URI", e.getMessage());
			assertTrue(e.getCause() instanceof IllegalArgumentException);
			assertEquals("The entity ID must be a URI", e.getCause().getMessage());
			assertTrue(e.getCause().getCause() instanceof URISyntaxException);
			assertEquals("Illegal character in path at index 1: a b c",
					e.getCause().getCause().getMessage());
		}
	}

	@Test
	public void testParseFromNullString() {

		try {
			EntityType.parse((String) null);
			fail();
		} catch (ParseException e) {
			assertEquals("The value must not be null or blank", e.getMessage());
		}
	}

	@Test
	public void testParseFromBlankString() {

		try {
			EntityType.parse(" ");
			fail();
		} catch (ParseException e) {
			assertEquals("The value must not be null or blank", e.getMessage());
		}
	}

	@Test
	public void testParseFromString() throws ParseException {

		String value = "https://c2id.com";

		assertEquals(value, EntityID.parse(value).getValue());
	}

	@Test
	public void testParseFromIssuer() throws ParseException {

		String value = "https://c2id.com";

		assertEquals(value, EntityID.parse(new Issuer(value)).getValue());
	}

	@Test
	public void testParseFromSubject() throws ParseException {

		String value = "https://c2id.com";

		assertEquals(value, EntityID.parse(new Subject(value)).getValue());
	}

	@Test
	public void testParseFromClientID() throws ParseException {

		String value = "https://c2id.com";

		assertEquals(value, EntityID.parse(new ClientID(value)).getValue());
	}
}
