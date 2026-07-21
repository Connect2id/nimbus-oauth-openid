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

import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkStatusRequestTest {


        private static final URI ENDPOINT = URI.create("https://tm.example.com/status");


        private static final Issuer ISSUER = new Issuer("https://tm.example.com");


        private static final Subject SUBJECT = new Subject("https://op.example.com");


        private static final TrustMarkType TRUST_MARK_TYPE = new TrustMarkType("123");


        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(new Date().getTime() / 1000);


        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(new Date().getTime() + 3600 * 1000);


        private static final TrustMarkClaimsSet TRUST_MARK_CLAIMS_SET = new TrustMarkClaimsSet(ISSUER, SUBJECT,
                                                                                               TRUST_MARK_TYPE, IAT, EXP);


        private static final SignedJWT TRUST_MARK;


        private static final RSAKey CLIENT_JWK;


        private static final PrivateKeyJWT PRIVATE_KEY_JWT;


        static {
                try {
                        TRUST_MARK = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256)
                                        .type(new JOSEObjectType("trust-mark+jwt")).keyID("1")
                                        .build(),
                                TRUST_MARK_CLAIMS_SET.toJWTClaimsSet());
                        TRUST_MARK.sign(new RSASSASigner(new RSAKeyGenerator(2048).generate()));
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }

                try {
                        CLIENT_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .generate();
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }

                try {
                        PRIVATE_KEY_JWT = new PrivateKeyJWT(
                                new ClientID(SUBJECT),
                                ENDPOINT,
                                JWSAlgorithm.RS256,
                                CLIENT_JWK.toPrivateKey(),
                                CLIENT_JWK.getKeyID(),
                                null);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void lifeCycle()
                throws Exception {

                TrustMarkStatusRequest request = new TrustMarkStatusRequest(ENDPOINT, TRUST_MARK);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(TRUST_MARK, request.getTrustMarkJWT());

                Map<String, List<String>> params = request.toParameters();
                assertEquals(Collections.singletonList(TRUST_MARK.serialize()), params.get("trust_mark"));
                assertEquals(1, params.size());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(ENDPOINT, httpRequest.getURI());
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED, httpRequest.getEntityContentType());
                params = httpRequest.getBodyAsFormParameters();
                assertEquals(Collections.singletonList(TRUST_MARK.serialize()), params.get("trust_mark"));
                assertEquals(1, params.size());

                request = TrustMarkStatusRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(TRUST_MARK.serialize(), request.getTrustMarkJWT().serialize());
        }


        @Test
        void constructorWithPrivateKeyJWT()
                throws Exception {

                TrustMarkStatusRequest request = new TrustMarkStatusRequest(ENDPOINT, PRIVATE_KEY_JWT, TRUST_MARK);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT, request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK, request.getTrustMarkJWT());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(ContentType.APPLICATION_URLENCODED, httpRequest.getEntityContentType());
                assertTrue(httpRequest.getURI().toString().startsWith(ENDPOINT.toString()));
                assertTrue(httpRequest.getQueryStringParameters().isEmpty());
                Map<String, List<String>> params = httpRequest.getBodyAsFormParameters();
                assertEquals(Collections.singletonList(TRUST_MARK.serialize()), params.get("trust_mark"));
                assertEquals(Collections.singletonList(PrivateKeyJWT.CLIENT_ASSERTION_TYPE),
                             params.get("client_assertion_type"));
                assertEquals(Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()),
                             params.get("client_assertion"));
                assertEquals(3, params.size());

                request = TrustMarkStatusRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                             request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(TRUST_MARK.serialize(), request.getTrustMarkJWT().serialize());

                // POST
                request = TrustMarkStatusRequest.parse(HTTPRequest.Method.POST, request.toParameters());
                assertNull(request.getEndpointURI());
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(),
                             request.getPrivateKeyJWT().getClientAssertion().serialize());
                assertEquals(TRUST_MARK.serialize(), request.getTrustMarkJWT().serialize());

                // With GET private_key_jwt is ignored
                request = TrustMarkStatusRequest.parse(HTTPRequest.Method.GET, request.toParameters());
                assertNull(request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK.serialize(), request.getTrustMarkJWT().serialize());
        }


        @Test
        void constructorNullTrustMark() {

                try {
                        new TrustMarkStatusRequest(ENDPOINT, null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void parseNotPOST() {
                try {
                        TrustMarkStatusRequest.parse(new HTTPRequest(HTTPRequest.Method.PUT, ENDPOINT));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be one of [GET, POST]", e.getMessage());
                }
        }


        @Test
        void parseMissingContentType() {
                try {
                        TrustMarkStatusRequest.parse(new HTTPRequest(HTTPRequest.Method.POST, ENDPOINT));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing HTTP Content-Type header", e.getMessage());
                }
        }


        @Test
        void parseInvalidContentType() {
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, ENDPOINT);
                httpRequest.setEntityContentType(ContentType.APPLICATION_JSON);
                httpRequest.setBody("{}");
                try {
                        TrustMarkStatusRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals(
                                "The HTTP Content-Type header must be application/x-www-form-urlencoded, received application/json",
                                e.getMessage());
                }
        }


        @Test
        void parseEmptyQuery() {
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, ENDPOINT);
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                try {
                        TrustMarkStatusRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark", e.getMessage());
                }
        }


        @Test
        void parseHttpRequestGET()
                throws Exception {

                // Serialized JWTs are URL-safe (base64url + dots), no encoding needed
                URI getURI = URI.create(ENDPOINT + "?trust_mark=" + TRUST_MARK.serialize());
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, getURI);

                TrustMarkStatusRequest request = TrustMarkStatusRequest.parse(httpRequest);
                assertEquals(ENDPOINT, request.getEndpointURI());
                assertNull(request.getPrivateKeyJWT());
                assertEquals(TRUST_MARK.serialize(), request.getTrustMarkJWT().serialize());
        }


        @Test
        void parseInvalidTrustMarkJWT() {

                try {
                        TrustMarkStatusRequest.parse(
                                HTTPRequest.Method.GET,
                                Collections.singletonMap("trust_mark", Collections.singletonList("not-a-jwt")));
                        fail();
                } catch (ParseException e) {
                        assertTrue(e.getMessage().startsWith("Invalid trust mark: "));
                }
        }
}
