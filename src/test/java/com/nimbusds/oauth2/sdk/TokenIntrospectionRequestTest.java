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

package com.nimbusds.oauth2.sdk;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.oauth2.sdk.auth.*;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.X509CertificateGenerator;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.TypelessAccessToken;
import com.nimbusds.oauth2.sdk.token.TypelessToken;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.security.cert.X509Certificate;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the token introspection request.
 */
class TokenIntrospectionRequestTest {


        @Test
        void rfcExampleBearerTokenAuth()
                throws Exception {

                // POST /introspect HTTP/1.1
                // Host: server.example.com
                // Accept: application/json
                // Content-Type: application/x-www-form-urlencoded
                // Authorization: Bearer 23410913-abewfq.123483
                //
                // token=2YotnFZFEjr1zCsicMWpAA

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(
                        URI.create("https://server.example.com/introspect"),
                        new BearerAccessToken("23410913-abewfq.123483"),
                        new TypelessToken("2YotnFZFEjr1zCsicMWpAA"));

                assertEquals(URI.create("https://server.example.com/introspect"), request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new BearerAccessToken("23410913-abewfq.123483"), request.getClientAuthorization());
                assertEquals("2YotnFZFEjr1zCsicMWpAA", request.getToken().getValue());
                assertTrue(request.getCustomParameters().isEmpty());

                // Output to HTTP request
                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertEquals("Bearer 23410913-abewfq.123483", httpRequest.getAuthorization());
                assertEquals("token=2YotnFZFEjr1zCsicMWpAA", httpRequest.getQuery());

                // Parse from HTTP request
                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(URI.create("https://server.example.com/introspect"), request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new BearerAccessToken("23410913-abewfq.123483"), request.getClientAuthorization());
                assertInstanceOf(TypelessToken.class, request.getToken());
                assertEquals("2YotnFZFEjr1zCsicMWpAA", request.getToken().getValue());
                assertTrue(request.getCustomParameters().isEmpty());
        }


        @Test
        void rfcExampleClientSecretBasicAuth()
                throws Exception {

                // POST /introspect HTTP/1.1
                // Host: server.example.com
                // Accept: application/json
                // Content-Type: application/x-www-form-urlencoded
                // Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
                //
                // token=mF_9.B5f-4.1JqM&token_type_hint=access_token

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(
                        URI.create("https://server.example.com/introspect"),
                        ClientSecretBasic.parse("Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW"),
                        new BearerAccessToken("mF_9.B5f-4.1JqM"));

                assertEquals(URI.create("https://server.example.com/introspect"), request.getEndpointURI());
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, request.getClientAuthentication().getMethod());
                assertEquals(new ClientID("s6BhdRkqt3"), request.getClientAuthentication().getClientID());
                assertEquals("gX1fBat3bV", ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret().getValue());
                assertNull(request.getClientAuthorization());
                assertEquals("mF_9.B5f-4.1JqM", request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());
                assertTrue(request.getCustomParameters().isEmpty());

                // Output to HTTP request
                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertEquals("Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW", httpRequest.getAuthorization());
                assertEquals(Collections.singletonList("mF_9.B5f-4.1JqM"), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(2, httpRequest.getBodyAsFormParameters().size());

                // Parse from HTTP request
                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(URI.create("https://server.example.com/introspect"), request.getEndpointURI());
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, request.getClientAuthentication().getMethod());
                assertEquals(new ClientID("s6BhdRkqt3"), request.getClientAuthentication().getClientID());
                assertEquals("gX1fBat3bV", ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret().getValue());
                assertNull(request.getClientAuthorization());
                assertEquals("mF_9.B5f-4.1JqM", request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());
                assertInstanceOf(TypelessAccessToken.class, request.getToken());
                assertTrue(request.getCustomParameters().isEmpty());
        }


        @Test
        void unauthenticated()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/inspect");
                BearerAccessToken accessToken = new BearerAccessToken("abc");

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(endpoint, accessToken);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken, request.getToken());
                assertNull(request.getClientAuthentication());
                assertNull(request.getClientAuthorization());
                assertTrue(request.getCustomParameters().isEmpty());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertNull(httpRequest.getAuthorization());
                assertEquals(Collections.singletonList(accessToken.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(2, httpRequest.getBodyAsFormParameters().size());

                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken.getValue(), request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());
                assertNull(request.getClientAuthentication());
                assertNull(request.getClientAuthorization());
                assertTrue(request.getCustomParameters().isEmpty());
        }


        @Test
        void unauthenticatedCustomParams()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/inspect");
                BearerAccessToken accessToken = new BearerAccessToken("abc");
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("ip", Collections.singletonList("10.20.30.40"));

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(endpoint, accessToken, customParams);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken, request.getToken());
                assertNull(request.getClientAuthentication());
                assertNull(request.getClientAuthorization());
                assertEquals(Collections.singletonList("10.20.30.40"), request.getCustomParameters().get("ip"));
                assertEquals(1, request.getCustomParameters().size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertNull(httpRequest.getAuthorization());
                assertEquals(Collections.singletonList(accessToken.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("10.20.30.40"), httpRequest.getBodyAsFormParameters().get("ip"));
                assertEquals(3, httpRequest.getBodyAsFormParameters().size());

                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken.getValue(), request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());
                assertNull(request.getClientAuthentication());
                assertNull(request.getClientAuthorization());
                assertEquals(Collections.singletonList("10.20.30.40"), request.getCustomParameters().get("ip"));
                assertEquals(1, request.getCustomParameters().size());
        }


        @Test
        void clientSecretBasicAuthenticatedCustomParams()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/inspect");
                ClientAuthentication clientAuth = new ClientSecretBasic(new ClientID("123"), new Secret("secret"));
                BearerAccessToken accessToken = new BearerAccessToken("abc");
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("ip", Collections.singletonList("10.20.30.40"));

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(endpoint, clientAuth, accessToken, customParams);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken, request.getToken());
                assertEquals(clientAuth, request.getClientAuthentication());
                assertNull(request.getClientAuthorization());
                assertEquals(Collections.singletonList("10.20.30.40"), request.getCustomParameters().get("ip"));
                assertEquals(1, request.getCustomParameters().size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertEquals(new ClientID("123"), ClientSecretBasic.parse(httpRequest.getAuthorization()).getClientID());
                assertEquals(new Secret("secret"), ClientSecretBasic.parse(httpRequest.getAuthorization()).getClientSecret());
                assertEquals(Collections.singletonList(accessToken.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("10.20.30.40"), httpRequest.getBodyAsFormParameters().get("ip"));
                assertEquals(3, httpRequest.getBodyAsFormParameters().size());

                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken.getValue(), request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());
                assertEquals(new ClientID("123"), request.getClientAuthentication().getClientID());
                assertEquals(new Secret("secret"), ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientAuthorization());
                assertEquals(Collections.singletonList("10.20.30.40"), request.getCustomParameters().get("ip"));
                assertEquals(1, request.getCustomParameters().size());
        }


        @Test
        void bearerTokenAuthorizedCustomParams()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/inspect");
                BearerAccessToken clientAuthz = new BearerAccessToken("xyz");
                BearerAccessToken accessToken = new BearerAccessToken("abc");
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("ip", Collections.singletonList("10.20.30.40"));

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(endpoint, clientAuthz, accessToken, customParams);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken, request.getToken());
                assertNull(request.getClientAuthentication());
                assertEquals(clientAuthz, request.getClientAuthorization());
                assertEquals(Collections.singletonList("10.20.30.40"), request.getCustomParameters().get("ip"));
                assertEquals(1, request.getCustomParameters().size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertEquals(clientAuthz.toAuthorizationHeader(), httpRequest.getAuthorization());
                assertEquals(Collections.singletonList(accessToken.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("10.20.30.40"), httpRequest.getBodyAsFormParameters().get("ip"));
                assertEquals(3, httpRequest.getBodyAsFormParameters().size());

                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(accessToken.getValue(), request.getToken().getValue());
                assertNull(request.getClientAuthentication());
                assertEquals(clientAuthz, request.getClientAuthorization());
                assertEquals(Collections.singletonList("10.20.30.40"), request.getCustomParameters().get("ip"));
                assertEquals(1, request.getCustomParameters().size());
        }


        @Test
        void mtlsBearerTokenAuthorized()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/introspect");

                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();
                AccessToken mtlsClientAuthz = new BearerAccessToken();
                AccessToken introspectedToken = new BearerAccessToken();

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(
                        endpoint,
                        mtlsClientAuthz,
                        introspectedToken);

                HTTPRequest httpRequest = request.toHTTPRequest();
                httpRequest.setClientX509Certificate(clientCert);

                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(introspectedToken.getValue(), request.getToken().getValue());
                assertEquals(mtlsClientAuthz.getValue(), request.getClientAuthorization().getValue());
                assertNull(request.getClientAuthentication());
        }


        @Test
        void parseEmptyAccessTokenValue() {

                URI endpoint = URI.create("https://c2id.com/token/introspect");

                for (String hint: Arrays.asList(
                        "token_type_hint=access_token&",
                        "token_type_hint=refresh_token&",
                        "" // none
                )) {

                        HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, endpoint);
                        httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                        httpRequest.setAuthorization(new BearerAccessToken("soo5Ruj8yieH").toAuthorizationHeader());
                        httpRequest.setBody(hint + "token=%20");

                        try {
                                TokenIntrospectionRequest.parse(httpRequest);
                                fail();
                        } catch (ParseException e) {
                                assertEquals("Missing required token parameter", e.getMessage());
                        }
                }
        }


        @Test
        void parseIgnoreUnknownTokenTypeHint()
                throws Exception {

                // POST /introspect HTTP/1.1
                // Host: server.example.com
                // Accept: application/json
                // Content-Type: application/x-www-form-urlencoded
                // Authorization: Bearer 23410913-abewfq.123483
                //
                // token=2YotnFZFEjr1zCsicMWpAA&token_type_hint=xxx

                // https://datatracker.ietf.org/doc/html/rfc7662#section-2.1
                // token_type_hint - An authorization server MAY ignore this
                // parameter.

                // Output to HTTP request
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, URI.create("https://server.example.com/introspect"));
                httpRequest.setAccept("application/json");
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setAuthorization(new BearerAccessToken("23410913-abewfq.123483").toAuthorizationHeader());
                httpRequest.setBody("token=2YotnFZFEjr1zCsicMWpAA&token_type_hint=xxx");

                // Parse from HTTP request
                TokenIntrospectionRequest request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(URI.create("https://server.example.com/introspect"), request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new BearerAccessToken("23410913-abewfq.123483"), request.getClientAuthorization());
                assertInstanceOf(TypelessToken.class, request.getToken());
                assertEquals("2YotnFZFEjr1zCsicMWpAA", request.getToken().getValue());
                assertTrue(request.getCustomParameters().isEmpty());
        }


        @Test
        void clientAuthenticationCandidatesRoundTrip()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/introspect");
                ClientID clientID = new ClientID("client-123");
                Secret clientSecret = new Secret("secret");

                ClientSecretBasic basicAuth = new ClientSecretBasic(clientID, clientSecret);
                ClientSecretPost postAuth = new ClientSecretPost(clientID, clientSecret);

                List<ClientAuthentication> clientAuthCandidates = Arrays.asList(
                        basicAuth,
                        postAuth
                );

                AccessToken introspectedToken = new BearerAccessToken("abc");
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("resource", Collections.singletonList("https://rs.example.com"));

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(
                        endpoint,
                        clientAuthCandidates,
                        introspectedToken,
                        customParams);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(basicAuth, request.getClientAuthentication());
                assertEquals(2, request.getClientAuthenticationCandidates().size());
                assertEquals(basicAuth, request.getClientAuthenticationCandidates().get(0));
                assertEquals(postAuth, request.getClientAuthenticationCandidates().get(1));
                assertEquals(introspectedToken, request.getToken());
                assertNull(request.getClientAuthorization());
                assertEquals(customParams, request.getCustomParameters());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertEquals(basicAuth.toHTTPAuthorizationHeader(), httpRequest.getAuthorization());
                assertEquals(Collections.singletonList(introspectedToken.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList(clientID.getValue()), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(Collections.singletonList(clientSecret.getValue()), httpRequest.getBodyAsFormParameters().get("client_secret"));
                assertEquals(Collections.singletonList("https://rs.example.com"), httpRequest.getBodyAsFormParameters().get("resource"));
                assertEquals(5, httpRequest.getBodyAsFormParameters().size());

                request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(clientID, request.getClientAuthentication().getClientID());
                assertInstanceOf(ClientSecretBasic.class, request.getClientAuthentication());
                assertEquals(2, request.getClientAuthenticationCandidates().size());

                ClientSecretBasic basicOut = (ClientSecretBasic)request.getClientAuthenticationCandidates().get(0);
                assertEquals(clientID, basicOut.getClientID());
                assertEquals(clientSecret, basicOut.getClientSecret());

                ClientSecretPost postOut = (ClientSecretPost)request.getClientAuthenticationCandidates().get(1);
                assertEquals(clientID, postOut.getClientID());
                assertEquals(clientSecret, postOut.getClientSecret());

                assertEquals(introspectedToken.getValue(), request.getToken().getValue());
                assertInstanceOf(TypelessAccessToken.class, request.getToken());
                assertNull(request.getClientAuthorization());
                assertEquals(customParams, request.getCustomParameters());
        }


        @Test
        void parseRejectMultipleClientAuthenticationCandidatesWithDiffClientID() {

                URI endpoint = URI.create("https://c2id.com/token/introspect");

                ClientSecretBasic basicAuth = new ClientSecretBasic(new ClientID("client-1"), new Secret("secret"));
                ClientSecretPost postAuth = new ClientSecretPost(new ClientID("client-2"), new Secret("secret"));

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, endpoint);
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("token=abc&token_type_hint=access_token");
                basicAuth.applyTo(httpRequest);
                postAuth.applyTo(httpRequest);

                try {
                        TokenIntrospectionRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The client authentication methods have different client_id values", e.getMessage());
                        assertEquals(400, e.getErrorObject().getHTTPStatusCode());
                        assertEquals(OAuth2Error.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                        assertEquals("Invalid request: The client authentication methods have different client_id values", e.getErrorObject().getDescription());
                }
        }


        @Test
        void parseClientAuthorizationPreferredOverClientAuthenticationCandidates()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/introspect");

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, endpoint);
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setAuthorization(new BearerAccessToken("bearer-authz").toAuthorizationHeader());
                httpRequest.setBody("token=abc&token_type_hint=access_token");

                TokenIntrospectionRequest request = TokenIntrospectionRequest.parse(httpRequest);

                assertEquals(endpoint, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertNull(request.getClientAuthenticationCandidates());
                assertEquals(new BearerAccessToken("bearer-authz"), request.getClientAuthorization());
                assertEquals("abc", request.getToken().getValue());
                assertInstanceOf(TypelessAccessToken.class, request.getToken());
                assertTrue(request.getCustomParameters().isEmpty());
        }
}

