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
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.ResolvedEntityStatement;
import com.nimbusds.openid.federation.sdk.entities.ResolvedEntityStatementClaimsSet;
import com.nimbusds.openid.federation.sdk.registration.ClientRegistrationType;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import com.nimbusds.openid.federation.sdk.trust.TrustChainTest;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


public class ResolveEntitySuccessResponseTest {


        public static final RSAKey RSA_JWK;


        public static final JWKSet SIMPLE_JWK_SET;


        private static final Issuer ISS = new Issuer("https://abc-federation.c2id.com");


        private static final Subject SUB = new Subject("https://op.c2id.com");


        private static final Date NOW = new Date();


        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW));


        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW) + 3600);


        private static final OIDCProviderMetadata OP_METADATA = new OIDCProviderMetadata(
                new Issuer(SUB),
                Collections.singletonList(SubjectType.PAIRWISE),
                Collections.singletonList(ClientRegistrationType.AUTOMATIC),
                null,
                URI.create("https://op.c2id.com/jwks.jwt"),
                null);


        private static final Map<EntityType, JSONObject> METADATA = new HashMap<>();


        private static final TrustChain TRUST_CHAIN = TrustChainTest.createSampleTrustChain();


        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        SIMPLE_JWK_SET = new JWKSet(RSA_JWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
                METADATA.put(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
        }


        static ResolvedEntityStatement createSampleResolveStatement() {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                try {
                        return ResolvedEntityStatement.sign(claimsSet, RSA_JWK);
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void lifeCycle()
                throws Exception {

                ResolvedEntityStatement statement = createSampleResolveStatement();

                ResolveEntitySuccessResponse response = new ResolveEntitySuccessResponse(statement);
                assertEquals(statement, response.getStatement());
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(ResolvedEntityStatement.CONTENT_TYPE, httpResponse.getEntityContentType());

                response = ResolveEntitySuccessResponse.parse(httpResponse);
                assertEquals(statement.getSignedJWT().serialize(), response.getStatement().getSignedJWT().serialize());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void rejectNotOK() {

                try {
                        ResolveEntitySuccessResponse.parse(new HTTPResponse(400));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code 400, must be [200]", e.getMessage());
                }
        }


        @Test
        void rejectInvalidContentType() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                httpResponse.setBody(createSampleResolveStatement().getSignedJWT().serialize());

                try {
                        ResolveEntitySuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/resolve-response+jwt, received application/json", e.getMessage());
                }
        }


        @Test
        void rejectEmptyBody() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ResolvedEntityStatement.CONTENT_TYPE);
                httpResponse.setBody("");

                try {
                        ResolveEntitySuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or empty HTTP message body", e.getMessage());
                }
        }


        @Test
        void rejectInvalidJWTFormat() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ResolvedEntityStatement.CONTENT_TYPE);
                httpResponse.setBody("not.a.valid.jwt");

                try {
                        ResolveEntitySuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid unsecured/JWS/JWE header: Invalid JSON object", e.getMessage());
                }
        }


        @Test
        void nullResolveStatement() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolveEntitySuccessResponse(null);
                });
        }


        @Test
        void rejectMalformedJWT() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ResolvedEntityStatement.CONTENT_TYPE);
                httpResponse.setBody("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.malformed");

                try {
                        ResolveEntitySuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid serialized unsecured/JWS/JWE object: Missing second delimiter", e.getMessage());
                }
        }
}
