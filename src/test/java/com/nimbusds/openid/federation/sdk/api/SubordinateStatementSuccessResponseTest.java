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
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.EntityStatement;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatementClaimsSet;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateStatementSuccessResponseTest {


        static final RSAKey SUPERIOR_RSA_JWK;


        static final RSAKey LEAF_RSA_JWK;


        static {
                try {
                        SUPERIOR_RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .algorithm(JWSAlgorithm.RS256)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                        LEAF_RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .algorithm(JWSAlgorithm.RS256)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        static final JWKSet LEAF_JWK_SET = new JWKSet(LEAF_RSA_JWK.toPublicJWK());


        static SubordinateStatementClaimsSet createSampleSubordinateStatementClaimsSet() {

                long nowTs = DateUtils.toSecondsSinceEpoch(new Date());

                return new SubordinateStatementClaimsSet(
                        new Issuer("https://ta.example.com"),
                        new Subject("https://op.example.com"),
                        DateUtils.fromSecondsSinceEpoch(nowTs),
                        DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
                        LEAF_JWK_SET);
        }


        static SubordinateStatement createSignedSubordinateStatement() {

                try {
                        SubordinateStatementClaimsSet claimsSet = createSampleSubordinateStatementClaimsSet();
                        return SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void lifeCycle()
                throws Exception {

                SubordinateStatement ss = createSignedSubordinateStatement();

                SubordinateStatementSuccessResponse response = new SubordinateStatementSuccessResponse(ss);
                assertEquals(ss, response.getStatement());
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(EntityStatement.CONTENT_TYPE.toString(), httpResponse.getEntityContentType().toString());
                assertEquals(ss.getSignedJWT().serialize(), httpResponse.getBody());

                response = SubordinateStatementSuccessResponse.parse(httpResponse);
                assertEquals(ss.getSignedJWT().serialize(), response.getStatement().getSignedJWT().getParsedString());
                assertTrue(response.indicatesSuccess());

                response.getStatement().verifySignature(
                        new JWKSet(SUPERIOR_RSA_JWK.toPublicJWK()),
                        FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        @Test
        void parseHTTPResponseNot200() {

                try {
                        SubordinateStatementSuccessResponse.parse(new HTTPResponse(404));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code 404, must be [200]", e.getMessage());
                }
        }


        @Test
        void parseHTTPResponseInvalidContentType() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpResponse.setBody(createSignedSubordinateStatement().getSignedJWT().serialize());

                try {
                        SubordinateStatementSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/entity-statement+jwt, received application/x-www-form-urlencoded", e.getMessage());
                }
        }


        @Test
        void parseHTTPResponseContentNotSignedJWT() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(EntityStatement.CONTENT_TYPE);
                httpResponse.setBody("invalid-signed-jwt");

                try {
                        SubordinateStatementSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWT serialization: Missing dot delimiter(s)", e.getMessage());
                }
        }
}
