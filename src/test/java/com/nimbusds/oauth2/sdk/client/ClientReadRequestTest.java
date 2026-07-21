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

package com.nimbusds.oauth2.sdk.client;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.BearerTokenError;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URL;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the client read request.
 */
class ClientReadRequestTest {


        @Test
        void cycle()
                throws Exception {

                URI uri = new URI("https://c2id.com/client-reg/123");
                BearerAccessToken accessToken = new BearerAccessToken();

                ClientReadRequest request = new ClientReadRequest(uri, accessToken);

                assertEquals(uri, request.getEndpointURI());
                assertEquals(accessToken, request.getAccessToken());

                HTTPRequest httpRequest = request.toHTTPRequest();

                assertEquals(HTTPRequest.Method.GET, httpRequest.getMethod());
                assertEquals(uri, httpRequest.getURL().toURI());
                assertEquals(accessToken.toAuthorizationHeader(), httpRequest.getAuthorization());

                request = ClientReadRequest.parse(httpRequest);

                assertEquals(uri.toString(), request.getEndpointURI().toString());
                assertEquals(accessToken.getValue(), request.getAccessToken().getValue());
        }


        @Test
        void parseWithMissingAuthorizationHeader()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/client-reg/123"));

                try {
                        ClientReadRequest.parse(httpRequest);

                        fail();

                } catch (ParseException e) {

                        assertInstanceOf(BearerTokenError.class, e.getErrorObject());

                        BearerTokenError bte = (BearerTokenError)e.getErrorObject();

                        assertEquals(401, bte.getHTTPStatusCode());
                        assertNull(bte.getCode());
                        assertEquals("Bearer", bte.toWWWAuthenticateHeader());
                }
        }
}
