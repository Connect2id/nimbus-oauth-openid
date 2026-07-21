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


import com.nimbusds.oauth2.sdk.SerializeException;
import com.nimbusds.oauth2.sdk.WellKnownPathComposeStrategy;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.Issuer;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class OIDCProviderConfigurationRequestTest {


        @Test
        void wellKnownPath() {

                assertEquals("/.well-known/openid-configuration", OIDCProviderConfigurationRequest.OPENID_PROVIDER_WELL_KNOWN_PATH);
        }


        @Test
        void construct() {

                Issuer issuer = new Issuer("https://c2id.com");

                OIDCProviderConfigurationRequest request = new OIDCProviderConfigurationRequest(issuer);

                assertEquals("https://c2id.com/.well-known/openid-configuration", request.getEndpointURI().toString());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://c2id.com/.well-known/openid-configuration", httpRequest.getURL().toString());
                assertTrue(httpRequest.getHeaderMap().isEmpty());
        }


        @Test
        void constructDefaultPostfix() {

                Issuer issuer = new Issuer("https://c2id.com/op");

                OIDCProviderConfigurationRequest request = new OIDCProviderConfigurationRequest(issuer);

                assertEquals("https://c2id.com/op/.well-known/openid-configuration", request.getEndpointURI().toString());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://c2id.com/op/.well-known/openid-configuration", httpRequest.getURL().toString());
                assertTrue(httpRequest.getHeaderMap().isEmpty());
        }


        @Test
        void constructPostfix() {

                Issuer issuer = new Issuer("https://c2id.com/op");

                OIDCProviderConfigurationRequest request = new OIDCProviderConfigurationRequest(issuer, WellKnownPathComposeStrategy.POSTFIX);

                assertEquals("https://c2id.com/op/.well-known/openid-configuration", request.getEndpointURI().toString());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://c2id.com/op/.well-known/openid-configuration", httpRequest.getURL().toString());
                assertTrue(httpRequest.getHeaderMap().isEmpty());
        }


        @Test
        void constructInfix() {

                Issuer issuer = new Issuer("https://c2id.com/op");

                OIDCProviderConfigurationRequest request = new OIDCProviderConfigurationRequest(issuer, WellKnownPathComposeStrategy.INFIX);

                assertEquals("https://c2id.com/.well-known/openid-configuration/op", request.getEndpointURI().toString());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://c2id.com/.well-known/openid-configuration/op", httpRequest.getURL().toString());
                assertTrue(httpRequest.getHeaderMap().isEmpty());
        }


        @Test
        void constructFromInvalidIssuer() {

                try {
                        new OIDCProviderConfigurationRequest(new Issuer("c2id.com")).toHTTPRequest();
                        fail();
                } catch (SerializeException e) {
                        assertEquals("URI is not absolute", e.getMessage());
                }
        }
}
