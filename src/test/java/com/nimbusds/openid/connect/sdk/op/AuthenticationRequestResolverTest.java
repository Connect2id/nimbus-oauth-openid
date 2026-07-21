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


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.Resource;
import com.nimbusds.jose.util.ResourceRetriever;
import com.nimbusds.jwt.*;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.ClaimsRequest;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.text.ParseException;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the OpenID authentication request resolver.
 */
class AuthenticationRequestResolverTest {


        @Test
        void requestObjectsUnsupported()
                throws Exception {

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver();
                assertNull(resolver.getJWTRetriever());
                assertNull(resolver.getJWTProcessor());

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid email"),
                        new ClientID("123"),
                        URI.create("https://example.com/cb"))
                        .build();

                // Pass through
                assertEquals(request, resolver.resolve(request, null));

                // Reject request_object
                JWT requestObject = new PlainJWT(new JWTClaimsSet.Builder()
                                                         .claim("scope", "openid email profile")
                                                         .build());

                request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        URI.create("https://example.com/cb"))
                        .requestObject(requestObject)
                        .build();

                try {
                        resolver.resolve(request, null);
                } catch (ResolveException e) {
                        assertEquals(OAuth2Error.REQUEST_NOT_SUPPORTED.getCode(), e.getErrorObject().getCode());
                        assertEquals(OAuth2Error.REQUEST_NOT_SUPPORTED.getDescription(), e.getErrorObject().getDescription());
                        assertEquals(request.getClientID(), e.getClientID());
                        assertEquals(request.getRedirectionURI(), e.getRedirectionURI());
                        assertNull(e.getState());
                        assertNull(e.getResponseMode());
                }


                // Reject request_uri
                request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        URI.create("https://example.com/cb"))
                        .requestURI(URI.create("https://example.com/request.jwt"))
                        .build();

                try {
                        resolver.resolve(request, null);
                } catch (ResolveException e) {
                        assertEquals(OAuth2Error.REQUEST_URI_NOT_SUPPORTED.getCode(), e.getErrorObject().getCode());
                        assertEquals(OAuth2Error.REQUEST_URI_NOT_SUPPORTED.getDescription(), e.getErrorObject().getDescription());
                        assertEquals(request.getClientID(), e.getClientID());
                        assertEquals(request.getRedirectionURI(), e.getRedirectionURI());
                        assertNull(e.getState());
                        assertNull(e.getResponseMode());
                }
        }


        @Test
        void requestObjectsOnlyPlainJWT()
                throws Exception {

                DefaultJWTProcessor jwtProcessor = new DefaultJWTProcessor() {
                        @Override
                        public JWTClaimsSet process(final PlainJWT plainJWT,
                                                    final SecurityContext context)
                                throws BadJOSEException, JOSEException {
                                try {
                                        return plainJWT.getJWTClaimsSet();
                                } catch (ParseException e) {
                                        throw new BadJOSEException(e.getMessage(), e);
                                }
                        }
                };

                ClaimsRequest claimsRequest = new ClaimsRequest();
                claimsRequest.addIDTokenClaim("name");
                claimsRequest.addIDTokenClaim("given_name");
                claimsRequest.addIDTokenClaim("family_name");

                JWT requestObject = new PlainJWT(new JWTClaimsSet.Builder()
                                                         .claim("scope", "openid email")
                                                         .claim("redirect_uri", "https://example.com/cb")
                                                         .claim("claims", claimsRequest.toJSONObject())
                                                         .build());

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        null)
                        .state(new State("xyz"))
                        .requestObject(requestObject)
                        .build();

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver(jwtProcessor);

                request = resolver.resolve(request, null);

                assertEquals(new ResponseType("code"), request.getResponseType());
                assertEquals(Scope.parse("openid email"), request.getScope());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(URI.create("https://example.com/cb"), request.getRedirectionURI());
                assertEquals(new State("xyz"), request.getState());
                claimsRequest = request.getClaims();
                assertTrue(claimsRequest.getIDTokenClaimNames(false).contains("name"));
                assertTrue(claimsRequest.getIDTokenClaimNames(false).contains("given_name"));
                assertTrue(claimsRequest.getIDTokenClaimNames(false).contains("family_name"));
                assertEquals(3, claimsRequest.getIDTokenClaimNames(false).size());
                assertTrue(claimsRequest.getUserInfoClaimNames(false).isEmpty());
                assertEquals(6, request.toParameters().size());
        }


        @Test
        void requestObjectsOnlyPlainJWTMissingRedirectURI()
                throws Exception {

                DefaultJWTProcessor jwtProcessor = new DefaultJWTProcessor() {
                        @Override
                        public JWTClaimsSet process(final PlainJWT plainJWT,
                                                    final SecurityContext context)
                                throws BadJOSEException, JOSEException {
                                try {
                                        return plainJWT.getJWTClaimsSet();
                                } catch (ParseException e) {
                                        throw new BadJOSEException(e.getMessage(), e);
                                }
                        }
                };

                ClaimsRequest claimsRequest = new ClaimsRequest();
                claimsRequest.addIDTokenClaim("name");
                claimsRequest.addIDTokenClaim("given_name");
                claimsRequest.addIDTokenClaim("family_name");

                JWT requestObject = new PlainJWT(new JWTClaimsSet.Builder()
                                                         .claim("scope", "openid email")
                                                         .claim("claims", claimsRequest.toJSONObject())
                                                         .build());

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        null)
                        .state(new State("xyz"))
                        .requestObject(requestObject)
                        .build();

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver(jwtProcessor);

                try {
                        resolver.resolve(request, null);
                } catch (ResolveException e) {
                        assertEquals("Couldn't create final OpenID authentication request: Missing redirect_uri parameter", e.getMessage());
                        assertEquals(OAuth2Error.INVALID_REQUEST_OBJECT.getCode(), e.getErrorObject().getCode());
                        assertEquals("Invalid request object parameter(s): Missing redirect_uri parameter", e.getErrorObject().getDescription());
                        assertNull(e.getRedirectionURI());
                        assertEquals(request.getState(), e.getState());
                }
        }


        @Test
        void requestObjectsOnlyPlainJWTBypassRegularAuthRequest()
                throws Exception {

                DefaultJWTProcessor jwtProcessor = new DefaultJWTProcessor() {
                        @Override
                        public JWTClaimsSet process(final PlainJWT plainJWT,
                                                    final SecurityContext context)
                                throws BadJOSEException, JOSEException {
                                try {
                                        return plainJWT.getJWTClaimsSet();
                                } catch (ParseException e) {
                                        throw new BadJOSEException(e.getMessage(), e);
                                }
                        }
                };

                ClaimsRequest claimsRequest = new ClaimsRequest();
                claimsRequest.addIDTokenClaim("name");
                claimsRequest.addIDTokenClaim("given_name");
                claimsRequest.addIDTokenClaim("family_name");

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        URI.create("https://example.com/cb"))
                        .state(new State("xyz"))
                        .build();

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver(jwtProcessor);

                assertEquals(request, resolver.resolve(request, null));
        }


        @Test
        void requestObjectsOnlyPlainJWTBadClaimsSetJSON()
                throws Exception {

                DefaultJWTProcessor jwtProcessor = new DefaultJWTProcessor() {
                        @Override
                        public JWTClaimsSet process(final PlainJWT plainJWT,
                                                    final SecurityContext context)
                                throws BadJOSEException, JOSEException {
                                try {
                                        return plainJWT.getJWTClaimsSet();
                                } catch (ParseException e) {
                                        throw new BadJOSEException(e.getMessage(), e);
                                }
                        }
                };

                ClaimsRequest claimsRequest = new ClaimsRequest();
                claimsRequest.addIDTokenClaim("name");
                claimsRequest.addIDTokenClaim("given_name");
                claimsRequest.addIDTokenClaim("family_name");

                PlainObject plainObject = new PlainObject(new Payload("not-json-object"));
                JWT requestObject = JWTParser.parse(plainObject.serialize());

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        null)
                        .state(new State("xyz"))
                        .requestObject(requestObject)
                        .build();

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver(jwtProcessor);

                try {
                        resolver.resolve(request, null);
                } catch (ResolveException e) {
                        assertEquals("Invalid request object: Payload of unsecured JOSE object is not a valid JSON object", e.getMessage());
                        assertEquals(OAuth2Error.INVALID_REQUEST_OBJECT.getCode(), e.getErrorObject().getCode());
                        assertEquals("Bad JWT / signature / HMAC / encryption", e.getErrorObject().getDescription());
                        assertNull(e.getRedirectionURI());
                        assertEquals(request.getState(), e.getState());
                }
        }


        @Test
        void requestURIHmacJWT()
                throws Exception {

                final Secret clientSecret = new Secret();

                DefaultJWTProcessor jwtProcessor = new DefaultJWTProcessor();
                jwtProcessor.setJWSKeySelector(new JWSKeySelector() {
                        @Override
                        public List<SecretKey> selectJWSKeys(JWSHeader header,
                                                             SecurityContext context) {
                                if (!JWSAlgorithm.HS256.equals(header.getAlgorithm())) {
                                        return null; // unsupported alg
                                }
                                SecretKey hmacKey = new SecretKeySpec(clientSecret.getValueBytes(), "HmacSha256");
                                return Collections.singletonList(hmacKey);
                        }
                });

                ClaimsRequest claimsRequest = new ClaimsRequest();
                claimsRequest.addIDTokenClaim("name");
                claimsRequest.addIDTokenClaim("given_name");
                claimsRequest.addIDTokenClaim("family_name");

                final SignedJWT requestObject = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder()
                        .claim("scope", "openid email")
                        .claim("redirect_uri", "https://example.com/cb")
                        .claim("claims", claimsRequest.toJSONObject())
                        .build());
                requestObject.sign(new MACSigner(clientSecret.getValueBytes()));

                ResourceRetriever jwtRetriever = new ResourceRetriever() {
                        @Override
                        public Resource retrieveResource(URL url)
                                throws IOException {
                                return new Resource(requestObject.serialize(), ContentType.APPLICATION_JWT.toString());
                        }
                };

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        null)
                        .state(new State("xyz"))
                        .requestURI(URI.create("https://example.com/request.jwt"))
                        .build();

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver(jwtProcessor, jwtRetriever);

                request = resolver.resolve(request, null);

                assertEquals(new ResponseType("code"), request.getResponseType());
                assertEquals(Scope.parse("openid email"), request.getScope());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(URI.create("https://example.com/cb"), request.getRedirectionURI());
                assertEquals(new State("xyz"), request.getState());
                claimsRequest = request.getClaims();
                assertTrue(claimsRequest.getIDTokenClaimNames(false).contains("name"));
                assertTrue(claimsRequest.getIDTokenClaimNames(false).contains("given_name"));
                assertTrue(claimsRequest.getIDTokenClaimNames(false).contains("family_name"));
                assertEquals(3, claimsRequest.getIDTokenClaimNames(false).size());
                assertTrue(claimsRequest.getUserInfoClaimNames(false).isEmpty());
                assertEquals(6, request.toParameters().size());
        }


        @Test
        void requestURIHmacJWTBadHMAC()
                throws Exception {

                final Secret clientSecret = new Secret();

                DefaultJWTProcessor jwtProcessor = new DefaultJWTProcessor();
                jwtProcessor.setJWSKeySelector(new JWSKeySelector() {
                        @Override
                        public List<SecretKey> selectJWSKeys(JWSHeader header,
                                                             SecurityContext context) {
                                if (!JWSAlgorithm.HS256.equals(header.getAlgorithm())) {
                                        return null; // unsupported alg
                                }
                                // Generate random secret to cause HMAC mismatch
                                SecretKey hmacKey = new SecretKeySpec(new Secret().getValueBytes(), "HmacSha256");
                                return Collections.singletonList(hmacKey);
                        }
                });

                ClaimsRequest claimsRequest = new ClaimsRequest();
                claimsRequest.addIDTokenClaim("name");
                claimsRequest.addIDTokenClaim("given_name");
                claimsRequest.addIDTokenClaim("family_name");

                final SignedJWT requestObject = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder()
                        .claim("scope", "openid email")
                        .claim("redirect_uri", "https://example.com/cb")
                        .claim("claims", claimsRequest.toJSONObject())
                        .build());
                requestObject.sign(new MACSigner(clientSecret.getValueBytes()));

                ResourceRetriever jwtRetriever = new ResourceRetriever() {
                        @Override
                        public Resource retrieveResource(URL url) {
                                return new Resource(requestObject.serialize(), ContentType.APPLICATION_JWT.toString());
                        }
                };

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        null)
                        .state(new State("xyz"))
                        .requestURI(URI.create("https://example.com/request.jwt"))
                        .build();

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver(jwtProcessor, jwtRetriever);

                try {
                        resolver.resolve(request, null);
                } catch (ResolveException e) {
                        assertEquals("Invalid request object: Signed JWT rejected: Invalid signature", e.getMessage());
                        assertEquals(OAuth2Error.INVALID_REQUEST_URI.getCode(), e.getErrorObject().getCode());
                        assertEquals("Bad JWT / signature / HMAC / encryption", e.getErrorObject().getDescription());
                        assertNull(e.getRedirectionURI());
                        assertEquals(request.getState(), e.getState());
                }
        }


        @Test
        void requestURIHmacJWTBadURL()
                throws Exception {

                final Secret clientSecret = new Secret();

                DefaultJWTProcessor jwtProcessor = new DefaultJWTProcessor();
                jwtProcessor.setJWSKeySelector(new JWSKeySelector() {
                        @Override
                        public List<SecretKey> selectJWSKeys(JWSHeader header,
                                                             SecurityContext context) {
                                if (!JWSAlgorithm.HS256.equals(header.getAlgorithm())) {
                                        return null; // unsupported alg
                                }
                                // Generate random secret to cause HMAC mismatch
                                SecretKey hmacKey = new SecretKeySpec(new Secret().getValueBytes(), "HmacSha256");
                                return Collections.singletonList(hmacKey);
                        }
                });

                ClaimsRequest claimsRequest = new ClaimsRequest();
                claimsRequest.addIDTokenClaim("name");
                claimsRequest.addIDTokenClaim("given_name");
                claimsRequest.addIDTokenClaim("family_name");

                final SignedJWT requestObject = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder()
                        .claim("scope", "openid email")
                        .claim("redirect_uri", "https://example.com/cb")
                        .claim("claims", claimsRequest.toJSONObject())
                        .build());
                requestObject.sign(new MACSigner(clientSecret.getValueBytes()));

                ResourceRetriever jwtRetriever = new ResourceRetriever() {
                        @Override
                        public Resource retrieveResource(URL url)
                                throws IOException {
                                throw new IOException("Connect timeout");
                        }
                };

                AuthenticationRequest request = new AuthenticationRequest.Builder(
                        new ResponseType("code"),
                        Scope.parse("openid"),
                        new ClientID("123"),
                        null)
                        .state(new State("xyz"))
                        .requestURI(URI.create("https://example.com/request.jwt"))
                        .build();

                AuthenticationRequestResolver resolver = new AuthenticationRequestResolver(jwtProcessor, jwtRetriever);

                try {
                        resolver.resolve(request, null);
                } catch (ResolveException e) {
                        assertEquals("Couldn't retrieve request_uri: Connect timeout", e.getMessage());
                        assertEquals(OAuth2Error.INVALID_REQUEST_URI.getCode(), e.getErrorObject().getCode());
                        assertEquals("Network error, check the request_uri", e.getErrorObject().getDescription());
                        assertNull(e.getRedirectionURI());
                        assertEquals(request.getState(), e.getState());
                }
        }
}
