/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2023, Connect2id Ltd and contributors.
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

import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.fail;

class IdentifierWithOptionalURIRepresentationTest {


	@Test
	void uriConstructor() {

                URI uri = URI.create("https://demo.c2id.com/userinfo");

                IdentifierWithOptionalURIRepresentation identifier = new IdentifierWithOptionalURIRepresentation(uri);
                assertEquals(uri, identifier.getURI());
                assertEquals(uri.toString(), identifier.getValue());

                assertEquals(identifier, new IdentifierWithOptionalURIRepresentation(uri));
                assertEquals(identifier.hashCode(), new IdentifierWithOptionalURIRepresentation(uri).hashCode());
        }


	@Test
	void stringConstructor() {

                String value = "%%%not-legal-uri%%%";
                IdentifierWithOptionalURIRepresentation identifier = new IdentifierWithOptionalURIRepresentation(value);
                assertNull(identifier.getURI());
                assertEquals(value, identifier.getValue());

                assertEquals(identifier, new IdentifierWithOptionalURIRepresentation(value));
                assertEquals(identifier.hashCode(), new IdentifierWithOptionalURIRepresentation(value).hashCode());
        }


	@Test
	void stringConstructorValueParsesToURI() {

                String value = "https://demo.c2id.com/userinfo";
                IdentifierWithOptionalURIRepresentation identifier = new IdentifierWithOptionalURIRepresentation(value);
                assertEquals(URI.create(value), identifier.getURI());
                assertEquals(value, identifier.getValue());

                assertEquals(identifier, new IdentifierWithOptionalURIRepresentation(value));
                assertEquals(identifier.hashCode(), new IdentifierWithOptionalURIRepresentation(value).hashCode());
        }


	@Test
	void uriConstructorNull() {

                try {
                        new IdentifierWithOptionalURIRepresentation((URI)null);
                        fail();
                } catch (NullPointerException e) {
                        assertEquals("Cannot invoke \"java.net.URI.toString()\" because \"uri\" is null", e.getMessage());
                }
        }


	@Test
	void stringConstructorNull() {

                try {
                        new IdentifierWithOptionalURIRepresentation((String)null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }
}
