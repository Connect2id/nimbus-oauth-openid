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
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URISyntaxException;

import static org.junit.jupiter.api.Assertions.*;


class EntityIDTest {


        @Test
        void uriConstructor() {

                URI uri = URI.create("https://c2id.com");
                EntityID entityID = new EntityID(uri);
                assertEquals(uri.toString(), entityID.getValue());
                assertEquals(uri, entityID.toURI());
        }


        @Test
        void issuerConstructor() {

                URI uri = URI.create("https://c2id.com");
                Issuer issuer = new Issuer(uri);
                EntityID entityID = new EntityID(issuer);
                assertEquals(issuer.getValue(), entityID.getValue());
                assertEquals(uri, entityID.toURI());
                assertEquals(issuer, entityID.toIssuer());
        }


        @Test
        void subjectConstructor() {

                URI uri = URI.create("https://c2id.com");
                Subject subject = new Subject(uri.toString());
                EntityID entityID = new EntityID(subject);
                assertEquals(subject.getValue(), entityID.getValue());
                assertEquals(uri, entityID.toURI());
                assertEquals(subject, entityID.toSubject());
        }


        @Test
        void clientIDConstructor() {

                ClientID clientID = new ClientID("https://c2id.com");
                EntityID entityID = new EntityID(clientID);
                assertEquals(clientID, entityID.toClientID());
        }


        @Test
        void stringConstructor() {

                String value = "https://c2id.com";

                EntityID id = new EntityID(value);
                assertEquals(value, id.getValue());
                assertEquals(value, id.toURI().toString());

                assertEquals(id, new EntityID(value));
                assertEquals(id.hashCode(), new EntityID(value).hashCode());

                assertNotSame(id, new EntityID("https://op.example.com"));
        }


        @Test
        void stringConstructorTrimSpaces() {

                String value = " https://c2id.com ";

                EntityID id = new EntityID(value);
                assertEquals(value.trim(), id.getValue());
                assertEquals(value.trim(), id.toURI().toString());

                assertEquals(id, new EntityID(value));
                assertEquals(id.hashCode(), new EntityID(value).hashCode());

                assertNotSame(id, new EntityID("https://op.example.com"));
        }


        @Test
        void equals() {

                EntityID id = new EntityID("https://c2id.com");

                assertEquals(id, new EntityID("https://c2id.com"));
                assertNotEquals(id, new EntityID("https://op.example.com"));
                assertNotEquals(null, id);
                assertNotEquals("https://c2id.com", id);
                assertEquals(id, id);
        }


        @Test
        void notURI() {

                try {
                        new EntityID("a b c");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The entity ID must be a URI", e.getMessage());
                        assertEquals("Illegal character in path at index 1: a b c", e.getCause().getMessage());
                }
        }


        @Test
        void uriSchemeNotHTTPSHTTP() {

                try {
                        new EntityID("ftp://example.com");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The entity ID must be a URI with https or http scheme", e.getMessage());
                }
        }


        @Test
        void uriSchemeMissingAuthority() {

                try {
                        new EntityID("https:///");
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The entity ID must be a URI with authority (hostname)", e.getMessage());
                }
        }


        @Test
        void parseFromStringNotURI() {

                try {
                        EntityID.parse("a b c");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The entity ID must be a URI", e.getMessage());
                        assertInstanceOf(IllegalArgumentException.class, e.getCause());
                        assertEquals("The entity ID must be a URI", e.getCause().getMessage());
                        assertInstanceOf(URISyntaxException.class, e.getCause().getCause());
                        assertEquals("Illegal character in path at index 1: a b c",
                                     e.getCause().getCause().getMessage());
                }
        }


        @Test
        void parseFromNullString() {

                try {
                        EntityType.parse((String)null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseFromBlankString() {

                try {
                        EntityType.parse(" ");
                        fail();
                } catch (ParseException e) {
                        assertEquals("The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseFromString()
                throws Exception {

                String value = "https://c2id.com";

                assertEquals(value, EntityID.parse(value).getValue());
        }


        @Test
        void parseFromIssuer()
                throws Exception {

                String value = "https://c2id.com";

                assertEquals(value, EntityID.parse(new Issuer(value)).getValue());
        }


        @Test
        void parseFromSubject()
                throws Exception {

                String value = "https://c2id.com";

                assertEquals(value, EntityID.parse(new Subject(value)).getValue());
        }


        @Test
        void parseFromClientID()
                throws Exception {

                String value = "https://c2id.com";

                assertEquals(value, EntityID.parse(new ClientID(value)).getValue());
        }
}
