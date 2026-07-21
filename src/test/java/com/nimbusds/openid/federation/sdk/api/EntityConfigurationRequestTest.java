/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.oauth2.sdk.WellKnownPathComposeStrategy;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;


class EntityConfigurationRequestTest {


        @Test
        void wellKnownConstant() {
                assertEquals("/.well-known/openid-federation", EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH);
        }


        @Test
        void construct() {

                EntityID entityID = new EntityID("https://op.c2id.com");
                EntityConfigurationRequest request = new EntityConfigurationRequest(entityID);

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://op.c2id.com/.well-known/openid-federation", httpRequest.getURL().toString());
        }


        @Test
        void constructDefaultPostfix() {

                EntityID entityID = new EntityID("https://op.c2id.com/server");
                EntityConfigurationRequest request = new EntityConfigurationRequest(entityID);

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://op.c2id.com/server/.well-known/openid-federation", httpRequest.getURL().toString());
        }


        @Test
        void constructPostfix() {

                EntityID entityID = new EntityID("https://op.c2id.com/server");
                EntityConfigurationRequest request = new EntityConfigurationRequest(entityID, WellKnownPathComposeStrategy.POSTFIX);

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://op.c2id.com/server/.well-known/openid-federation", httpRequest.getURL().toString());
        }


        @Test
        void constructInfix() {

                EntityID entityID = new EntityID("https://op.c2id.com/server");
                EntityConfigurationRequest request = new EntityConfigurationRequest(entityID, WellKnownPathComposeStrategy.INFIX);

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://op.c2id.com/.well-known/openid-federation/server", httpRequest.getURL().toString());
        }


        @Test
        void constructTrailingSlashInURI() {

                EntityID entityID = new EntityID("https://op.c2id.com/");
                EntityConfigurationRequest request = new EntityConfigurationRequest(entityID);

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals("https://op.c2id.com/.well-known/openid-federation", httpRequest.getURL().toString());
        }
}
