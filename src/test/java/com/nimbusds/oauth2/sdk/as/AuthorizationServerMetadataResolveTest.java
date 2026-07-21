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

package com.nimbusds.oauth2.sdk.as;


import com.nimbusds.oauth2.sdk.GeneralException;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPRequestConfigurator;
import com.nimbusds.oauth2.sdk.http.HTTPRequestModifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.URL;

import static net.jadler.Jadler.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


class AuthorizationServerMetadataResolveTest {


        @BeforeEach
        void setUp() {
                initJadler();
        }


        @AfterEach
        void tearDown() {
                closeJadler();
        }


        @Test
        void resolveOK()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                AuthorizationServerMetadata metadata = new AuthorizationServerMetadata(issuer);
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                AuthorizationServerMetadata result = AuthorizationServerMetadata.resolve(issuer);

                assertEquals(issuer, result.getIssuer());
        }


        @Test
        void resolveWithPathOK()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port() + "/tenant-1");

                AuthorizationServerMetadata metadata = new AuthorizationServerMetadata(issuer);
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/tenant-1/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                AuthorizationServerMetadata result = AuthorizationServerMetadata.resolve(issuer);

                assertEquals(issuer, result.getIssuer());
        }


        @Test
        void resolveWithPathTrailingSlashOK()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port() + "/tenant-1/");

                AuthorizationServerMetadata metadata = new AuthorizationServerMetadata(issuer);
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/tenant-1/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                AuthorizationServerMetadata result = AuthorizationServerMetadata.resolve(issuer);

                assertEquals(issuer, result.getIssuer());
        }


        @Test
        void resolveWithPathTrailingSlashFlagOK()
                throws Exception {

                final Issuer noTrailingSlashIssuer = new Issuer("https://localhost:" + port() + "/tenant-1");

                AuthorizationServerMetadata metadata = new AuthorizationServerMetadata(noTrailingSlashIssuer);
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/tenant-1/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                Issuer issuerWithSlashToCompare = new Issuer("https://localhost:" + port() + "/tenant-1/");

                try {
                        AuthorizationServerMetadata.resolve(
                                issuerWithSlashToCompare,
                                null,
                                new HTTPRequestModifier() {
                                        @Override
                                        public HTTPRequest modify(HTTPRequest httpRequest) {
                                                // Jadler cannot handle HTTPS
                                                String replacedURI = httpRequest.getURI().toString().replace("https://", "http://");
                                                HTTPRequest modified = new HTTPRequest(httpRequest.getMethod(), URI.create(replacedURI));
                                                modified.setAccept("application/json");
                                                return modified;
                                        }
                                },
                                false);
                        fail();
                } catch (GeneralException generalException) {
                        assertEquals("The returned issuer doesn't match the expected: https://localhost:" + port() + "/tenant-1",
                                     generalException.getMessage(),
                                     "Wrong message");
                }

                AuthorizationServerMetadata resolvedMetadata = AuthorizationServerMetadata.resolve(
                        issuerWithSlashToCompare,
                        null,
                        new HTTPRequestModifier() {
                                @Override
                                public HTTPRequest modify(HTTPRequest httpRequest) {
                                        // Jadler cannot handle HTTPS
                                        String replacedURI = httpRequest.getURI().toString().replace("https://", "http://");
                                        HTTPRequest modified = new HTTPRequest(httpRequest.getMethod(), URI.create(replacedURI));
                                        modified.setAccept("application/json");
                                        return modified;
                                }
                        },
                        true);

                assertEquals(metadata.toJSONObject(), resolvedMetadata.toJSONObject());
        }


        @Test
        void resolveWithConfigurator()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                AuthorizationServerMetadata metadata = new AuthorizationServerMetadata(issuer);
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/oauth-authorization-server")
                        .havingHeaderEqualTo("Accept", "application/json")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                AuthorizationServerMetadata result = AuthorizationServerMetadata.resolve(
                        issuer,
                        new HTTPRequestConfigurator() {
                                @Override
                                public void configure(HTTPRequest httpRequest) {
                                        httpRequest.setAccept("application/json");
                                }
                        });

                assertEquals(issuer, result.getIssuer());
        }


        @Test
        void resolveInvalidMetadata()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody("{}");

                try {
                        AuthorizationServerMetadata.resolve(issuer);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key issuer", e.getMessage());
                }
        }


        @Test
        void resolveNotFound404()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(404)
                        .withContentType("text/plain")
                        .withBody("Not Found");

                try {
                        AuthorizationServerMetadata.resolve(issuer);
                        fail();
                } catch (IOException e) {
                        assertEquals("Couldn't download OAuth 2.0 Authorization Server metadata from http://localhost:" + port() + "/.well-known/oauth-authorization-server: Status code 404", e.getMessage());
                }
        }


        @Test
        void issuerMismatch()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                AuthorizationServerMetadata metadata = new AuthorizationServerMetadata(new Issuer("http://localhost/abcdef"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                try {
                        AuthorizationServerMetadata.resolve(issuer);
                        fail();
                } catch (GeneralException e) {
                        assertEquals("The returned issuer doesn't match the expected: http://localhost/abcdef", e.getMessage());
                }
        }


        @Test
        void issuerWithAltBaseURL()
                throws Exception {

                Issuer issuer = new Issuer("https://op.example.com");
                URL altBaseURL = new URL("http://localhost:" + port());

                AuthorizationServerMetadata metadata = new AuthorizationServerMetadata(issuer);
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/oauth-authorization-server")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                try {
                        AuthorizationServerMetadata result = AuthorizationServerMetadata.resolve(issuer, altBaseURL);
                        assertEquals(metadata.toJSONObject(), result.toJSONObject());
                } catch (GeneralException e) {
                        fail("Should not raise exception: " + e.getLocalizedMessage());
                }
        }


        @Test
        void resolveURLIllegalIssuer() {

                try {
                        AuthorizationServerMetadata.resolveURL(new Issuer("a b c"));
                        fail();
                } catch (GeneralException e) {
                        assertEquals("The issuer is not a valid URL", e.getMessage());
                }
        }


        @Test
        void resolveURLIllegalIssuerContainsQuery() {

                try {
                        AuthorizationServerMetadata.resolveURL(new Issuer("https://op.example.com?abc"));
                        fail();
                } catch (GeneralException e) {
                        assertEquals("The issuer must not contain a query component", e.getMessage());
                }
        }
}
