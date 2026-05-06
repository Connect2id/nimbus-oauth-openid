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

package com.nimbusds.openid.federation.sdk.api;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.federation.sdk.api.HistoricalKeysResponse;
import com.nimbusds.openid.federation.sdk.api.HistoricalKeysSuccessResponse;
import junit.framework.TestCase;

import java.util.*;

public class HistoricalKeysSuccessResponseTest extends TestCase {


        public static final RSAKey SIGNING_RSA_JWK;
        public static final JWKSet PAYLOAD_JWK_SET;
        private static final Issuer ISS = new Issuer("https://abc-federation.c2id.com");
        private static final Date NOW = new Date();
        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW));

        static {
                try {
                        SIGNING_RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                        PAYLOAD_JWK_SET = new JWKSet(
                                Arrays.asList(
                                        (JWK) new RSAKeyGenerator(2048)
                                                .keyIDFromThumbprint(true)
                                                .expirationTime(new Date(NOW.getTime() - 3600 * 1000L))
                                                .generate()
                                                .toPublicJWK(),
                                        new ECKeyGenerator(Curve.P_256)
                                                .keyIDFromThumbprint(true)
                                                .expirationTime(new Date(NOW.getTime() - 2 * 3600 * 1000L))
                                                .generate()
                                                .toPublicJWK()
                                )
                        );

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public void testConstants() {

                assertEquals("jwk-set+jwt", HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE.getType());
                assertEquals("application/jwk-set+jwt", HistoricalKeysSuccessResponse.CONTENT_TYPE.toString());
        }


        public void testLifeCycle()
                throws Exception {

                HistoricalKeysSuccessResponse.validateJWKList(PAYLOAD_JWK_SET.getKeys());

                HistoricalKeysSuccessResponse response = HistoricalKeysSuccessResponse.sign(ISS, IAT, PAYLOAD_JWK_SET, SIGNING_RSA_JWK, JWSAlgorithm.RS256);

                assertEquals(ISS, response.getIssuer());
                assertEquals(IAT, response.getIssueTime());
                assertEquals(PAYLOAD_JWK_SET, response.getJWKSet());

                SignedJWT signedJWKSet = response.getSignedJWKSet();

                JWSHeader header = signedJWKSet.getHeader();
                assertEquals(JWSAlgorithm.RS256, header.getAlgorithm());
                assertEquals(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE, header.getType());
                assertNotNull(header.getKeyID());
                assertEquals(SIGNING_RSA_JWK.getKeyID(), header.getKeyID());
                assertEquals(3, header.toJSONObject().size());

                JWKSet parsedJWKSet = JWKSet.parse(signedJWKSet.getPayload().toJSONObject());
                assertEquals(ISS.getValue(), parsedJWKSet.getAdditionalMembers().get("iss"));
                assertEquals(DateUtils.toSecondsSinceEpoch(IAT), parsedJWKSet.getAdditionalMembers().get("iat"));
                assertEquals(2, parsedJWKSet.getAdditionalMembers().size());

                assertEquals(PAYLOAD_JWK_SET.toJSONObject(), new JWKSet(parsedJWKSet.getKeys()).toJSONObject());

                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(HistoricalKeysSuccessResponse.CONTENT_TYPE, httpResponse.getEntityContentType());
                assertEquals(signedJWKSet.serialize(), httpResponse.getBody());

                response = HistoricalKeysSuccessResponse.parse(httpResponse);

                assertEquals(ISS, response.getIssuer());
                assertEquals(IAT, response.getIssueTime());
                assertEquals(parsedJWKSet, response.getJWKSet());
                assertEquals(signedJWKSet.serialize(), response.getSignedJWKSet().serialize());

                response = HistoricalKeysResponse.parse(httpResponse).toSuccessResponse();

                assertEquals(ISS, response.getIssuer());
                assertEquals(IAT, response.getIssueTime());
                assertEquals(parsedJWKSet, response.getJWKSet());
                assertEquals(signedJWKSet.serialize(), response.getSignedJWKSet().serialize());
        }


        public void testLifeCycle_emptyJWKSet()
                throws Exception {

                JWKSet emptyJWKSet = new JWKSet();

                HistoricalKeysSuccessResponse.validateJWKList(emptyJWKSet.getKeys());

                HistoricalKeysSuccessResponse response = HistoricalKeysSuccessResponse.sign(ISS, IAT, emptyJWKSet, SIGNING_RSA_JWK, JWSAlgorithm.RS256);

                assertEquals(ISS, response.getIssuer());
                assertEquals(IAT, response.getIssueTime());
                assertEquals(emptyJWKSet, response.getJWKSet());

                SignedJWT signedJWKSet = response.getSignedJWKSet();

                JWSHeader header = signedJWKSet.getHeader();
                assertEquals(JWSAlgorithm.RS256, header.getAlgorithm());
                assertEquals(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE, header.getType());
                assertNotNull(header.getKeyID());
                assertEquals(SIGNING_RSA_JWK.getKeyID(), header.getKeyID());
                assertEquals(3, header.toJSONObject().size());

                JWKSet parsedJWKSet = JWKSet.parse(signedJWKSet.getPayload().toJSONObject());
                assertEquals(ISS.getValue(), parsedJWKSet.getAdditionalMembers().get("iss"));
                assertEquals(DateUtils.toSecondsSinceEpoch(IAT), parsedJWKSet.getAdditionalMembers().get("iat"));
                assertEquals(2, parsedJWKSet.getAdditionalMembers().size());

                assertEquals(emptyJWKSet.toJSONObject(), new JWKSet(parsedJWKSet.getKeys()).toJSONObject());

                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(HistoricalKeysSuccessResponse.CONTENT_TYPE, httpResponse.getEntityContentType());
                assertEquals(signedJWKSet.serialize(), httpResponse.getBody());

                response = HistoricalKeysSuccessResponse.parse(httpResponse);

                assertEquals(ISS, response.getIssuer());
                assertEquals(IAT, response.getIssueTime());
                assertEquals(parsedJWKSet, response.getJWKSet());
                assertEquals(signedJWKSet.serialize(), response.getSignedJWKSet().serialize());

                response = HistoricalKeysResponse.parse(httpResponse).toSuccessResponse();

                assertEquals(ISS, response.getIssuer());
                assertEquals(IAT, response.getIssueTime());
                assertEquals(parsedJWKSet, response.getJWKSet());
                assertEquals(signedJWKSet.serialize(), response.getSignedJWKSet().serialize());
        }


        public void testParse_missingTypHeader() throws Exception {

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));
                JWKSet jwkSet = new JWKSet(PAYLOAD_JWK_SET.getKeys(), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject())
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid JWT typ header", e.getMessage());
                }
        }


        public void testParse_invalidTypHeader() throws Exception {

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));
                JWKSet jwkSet = new JWKSet(PAYLOAD_JWK_SET.getKeys(), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(JOSEObjectType.JWT)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject())
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid JWT typ header", e.getMessage());
                }
        }


        public void testParse_missingKeyIDHeader() throws Exception {

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));
                JWKSet jwkSet = new JWKSet(PAYLOAD_JWK_SET.getKeys(), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject())
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JWT kid header", e.getMessage());
                }
        }


        public void testParse_invalidJWKSet() throws Exception {

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(customMembers)
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWK set: Missing required \"keys\" member", e.getMessage());
                }
        }


        public void testParse_missingIss() throws Exception {

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));
                JWKSet jwkSet = new JWKSet(PAYLOAD_JWK_SET.getKeys(), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject())
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iss", e.getMessage());
                }
        }


        public void testParse_missingIat() throws Exception {

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                JWKSet jwkSet = new JWKSet(PAYLOAD_JWK_SET.getKeys(), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject())
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }


        public void testParse_payloadJWKSet_privateKey() throws Exception {

                JWK payloadJWK = (JWK) new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .expirationTime(new Date(NOW.getTime() - 3600 * 1000L))
                        .generate();

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));
                JWKSet jwkSet = new JWKSet(Collections.singletonList(payloadJWK), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject(false))
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWK set: The JWK must be public", e.getMessage());
                }
        }


        public void testParse_payloadJWKSet_missingKeyID() throws Exception {

                JWK payloadJWK = (JWK) new RSAKeyGenerator(2048)
                        .expirationTime(new Date(NOW.getTime() - 3600 * 1000L))
                        .generate()
                        .toPublicJWK();

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));
                JWKSet jwkSet = new JWKSet(Collections.singletonList(payloadJWK), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject())
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWK set: The JWK must have a kid", e.getMessage());
                }
        }


        public void testParse_payloadJWKSet_missingExp() throws Exception {

                JWK payloadJWK = (JWK) new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .generate()
                        .toPublicJWK();

                Map<String, Object> customMembers = new HashMap<>();
                customMembers.put("iss", ISS.getValue());
                customMembers.put("iat", DateUtils.toSecondsSinceEpoch(IAT));
                JWKSet jwkSet = new JWKSet(Collections.singletonList(payloadJWK), customMembers);

                SignedJWT signedJWKSet = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        JWTClaimsSet.parse(jwkSet.toJSONObject())
                );
                signedJWKSet.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(signedJWKSet.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWK set: The JWK must have an exp", e.getMessage());
                }
        }


        public void testParse_payloadNotJSONObject() throws Exception {

                JWSObject jwsObject = new JWSObject(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(HistoricalKeysSuccessResponse.JOSE_OBJECT_TYPE)
                                .keyID(SIGNING_RSA_JWK.getKeyID())
                                .build(),
                        new Payload("xxx")
                );
                jwsObject.sign(new RSASSASigner(SIGNING_RSA_JWK));

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(HistoricalKeysSuccessResponse.CONTENT_TYPE);
                httpResponse.setBody(jwsObject.serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Payload of JWS object is not a valid JSON object", e.getMessage());
                }
        }
}
