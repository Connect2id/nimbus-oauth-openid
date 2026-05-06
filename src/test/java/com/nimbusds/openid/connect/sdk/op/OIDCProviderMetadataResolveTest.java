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

package com.nimbusds.openid.connect.sdk.op;


import com.nimbusds.oauth2.sdk.GeneralException;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPRequestConfigurator;
import com.nimbusds.oauth2.sdk.http.HTTPRequestModifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.SubjectType;
import net.minidev.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.util.Collections;

import static net.jadler.Jadler.*;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;


public class OIDCProviderMetadataResolveTest {


        @Before
        public void setUp() {
                initJadler();
        }


        @After
        public void tearDown() {
                closeJadler();
        }


        @Test
        public void testResolveOK()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                OIDCProviderMetadata metadata = new OIDCProviderMetadata(
                        issuer,
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("http://localhost:" + port() + "/jwks.json"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                OIDCProviderMetadata result = OIDCProviderMetadata.resolve(issuer);

                assertEquals(issuer, result.getIssuer());
        }


        @Test
        public void testResolveWithPathOK()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port() + "/tenant-1");

                OIDCProviderMetadata metadata = new OIDCProviderMetadata(
                        issuer,
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("http://localhost:" + port() + "/jwks.json"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/tenant-1/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                OIDCProviderMetadata result = OIDCProviderMetadata.resolve(issuer);

                assertEquals(issuer, result.getIssuer());
        }


        @Test
        public void testResolveWithPathTrailingSlashOK()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port() + "/tenant-1/");

                OIDCProviderMetadata metadata = new OIDCProviderMetadata(
                        issuer,
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("http://localhost:" + port() + "/jwks.json"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/tenant-1/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                OIDCProviderMetadata result = OIDCProviderMetadata.resolve(issuer);

                assertEquals(issuer, result.getIssuer());
        }


        @Test
        public void testResolveWithPathTrailingSlashFlagOK()
                throws Exception {

                final Issuer noTrailingSlashIssuer = new Issuer("https://localhost:" + port() + "/tenant-1");

                OIDCProviderMetadata metadata = new OIDCProviderMetadata(
                        noTrailingSlashIssuer,
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("http://localhost:" + port() + "/jwks.json"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/tenant-1/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                Issuer issuerWithSlashToCompare = new Issuer("https://localhost:" + port() + "/tenant-1/");

                try {
                        OIDCProviderMetadata.resolve(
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
                        assertEquals("Wrong message",
                                     "The returned issuer doesn't match the expected: https://localhost:" + port() + "/tenant-1",
                                     generalException.getMessage());
                }

                OIDCProviderMetadata resolvedMetadata = OIDCProviderMetadata.resolve(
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
        public void testResolveWithConfigurator()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                OIDCProviderMetadata metadata = new OIDCProviderMetadata(
                        issuer,
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("http://localhost:" + port() + "/jwks.json"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/openid-configuration")
                        .havingHeaderEqualTo("Accept", "application/json")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                OIDCProviderMetadata result = OIDCProviderMetadata.resolve(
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
        public void testResolveInvalidMetadata()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("issuer", issuer.getValue());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(jsonObject.toJSONString());

                try {
                        OIDCProviderMetadata.resolve(issuer);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key subject_types_supported", e.getMessage());
                }
        }


        @Test
        public void testResolveNotFound404()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/openid-configuration")
                        .respond()
                        .withStatus(404)
                        .withContentType("text/plain")
                        .withBody("Not Found");

                try {
                        OIDCProviderMetadata.resolve(issuer);
                        fail();
                } catch (IOException e) {
                        assertEquals("Couldn't download OpenID Provider metadata from http://localhost:" + port() + "/.well-known/openid-configuration: Status code 404", e.getMessage());
                }
        }


        @Test
        public void testIssuerMismatch()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                OIDCProviderMetadata metadata = new OIDCProviderMetadata(
                        new Issuer("http://localhost/abcdef"),
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("http://localhost:" + port() + "/jwks.json"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                try {
                        OIDCProviderMetadata.resolve(issuer);
                        fail("Didn't raise issuer mismatch exception");
                } catch (GeneralException e) {
                        assertEquals("The returned issuer doesn't match the expected: http://localhost/abcdef", e.getMessage());
                }
        }


        @Test
        public void testIssuerWithAltBaseURL() throws Exception {

                Issuer issuer = new Issuer("https://op.example.com");
                URL altBaseURL = new URL("http://localhost:" + port());

                OIDCProviderMetadata metadata = new OIDCProviderMetadata(
                        issuer,
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("http://localhost:" + port() + "/jwks.json"));
                metadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(metadata.toJSONObject().toJSONString());

                try {
                        OIDCProviderMetadata result = OIDCProviderMetadata.resolve(issuer, altBaseURL);
                        assertEquals(metadata.toJSONObject(), result.toJSONObject());
                } catch (GeneralException e) {
                        fail("Should not raise exception: " + e.getLocalizedMessage());
                }
        }


        @Test
        public void testResolveURL_illegalIssuer() {

                try {
                        OIDCProviderMetadata.resolveURL(new Issuer("a b c"));
                        fail();
                } catch (GeneralException e) {
                        assertEquals("The issuer is not a valid URL", e.getMessage());
                }
        }


        @Test
        public void testResolveURL_illegalIssuer_containsQuery() {

                try {
                        OIDCProviderMetadata.resolveURL(new Issuer("https://op.example.com?abc"));
                        fail();
                } catch (GeneralException e) {
                        assertEquals("The issuer must not contain a query component", e.getMessage());
                }
        }
}

