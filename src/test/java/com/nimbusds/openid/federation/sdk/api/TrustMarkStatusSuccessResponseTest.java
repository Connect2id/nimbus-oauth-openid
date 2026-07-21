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


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.trust.marks.*;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkStatusSuccessResponseTest {


        private static final RSAKey RSA_JWK;


        private static final Issuer ISSUER = new Issuer("https://abc-federation.c2id.com");


        private static final TrustMarkClaimsSet TRUST_MARK_CLAIMS_SET = new TrustMarkClaimsSet(
                ISSUER,
                new Subject("https://rp.example.com"),
                new TrustMarkType("https://abs-federation.c2id.com/trust-marks/gold"),
                new Date(),
                new Date(new Date().getTime() + 3600 * 1000)
        );


        private static final TrustMark TRUST_MARK;


        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                        TRUST_MARK = TrustMark.sign(TRUST_MARK_CLAIMS_SET, RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void lifecycle()
                throws Exception {

                TrustMarkStatusClaimsSet trustMarkStatusClaimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER,
                        new Date(),
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE
                );

                TrustMarkStatusStatement statement = TrustMarkStatusStatement.sign(trustMarkStatusClaimsSet, RSA_JWK);

                TrustMarkStatusSuccessResponse response = new TrustMarkStatusSuccessResponse(statement);
                assertTrue(response.indicatesSuccess());
                assertEquals(statement, response.getStatement());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(TrustMarkStatusStatement.CONTENT_TYPE.toString(), httpResponse.getEntityContentType().toString());
                assertEquals(statement.getSignedJWT().serialize(), httpResponse.getBody());

                response = TrustMarkStatusSuccessResponse.parse(httpResponse);
                assertTrue(response.indicatesSuccess());
                assertEquals(statement.getSignedJWT().serialize(), response.getStatement().getSignedJWT().serialize());
        }


        @Test
        void parseRejectNotOK() {

                try {
                        TrustMarkStatusSuccessResponse.parse(new HTTPResponse(400));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code 400, must be [200]", e.getMessage());
                }
        }


        @Test
        void parseMissingContentType()
                throws Exception {

                TrustMarkStatusClaimsSet trustMarkStatusClaimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER,
                        new Date(),
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE
                );

                TrustMarkStatusStatement statement = TrustMarkStatusStatement.sign(trustMarkStatusClaimsSet, RSA_JWK);

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setBody(statement.getSignedJWT().serialize());

                try {
                        TrustMarkStatusSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing HTTP Content-Type header", e.getMessage());
                }
        }


        @Test
        void parseInvalidJWT() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(TrustMarkStatusStatement.CONTENT_TYPE);
                httpResponse.setBody("invalid-jwt-string");

                try {
                        TrustMarkStatusSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWT serialization: Missing dot delimiter(s)", e.getMessage());
                }
        }


        @Test
        void parseEmptyBody() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(TrustMarkStatusStatement.CONTENT_TYPE);
                httpResponse.setBody("");

                try {
                        TrustMarkStatusSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or empty HTTP message body", e.getMessage());
                }
        }


        @Test
        void constructorNullStatement() {
                assertThrows(NullPointerException.class, ()->{

                        new TrustMarkStatusSuccessResponse(null);
                });
        }
}
