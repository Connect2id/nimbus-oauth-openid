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
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.federation.sdk.entities.HistoricalKeysStatement;
import com.nimbusds.openid.federation.sdk.entities.HistoricalKeysStatementClaimsSet;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assertions.assertEquals;


public class HistoricalKeysSuccessResponseTest {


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


	@Test
	void lifeCycle() throws Exception {
                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT, PAYLOAD_JWK_SET.getKeys());
                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, SIGNING_RSA_JWK);
                HistoricalKeysSuccessResponse response = new HistoricalKeysSuccessResponse(statement);
                assertEquals(response.getStatement(), statement);
                assertTrue(response.indicatesSuccess());
                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(HistoricalKeysStatement.CONTENT_TYPE, httpResponse.getEntityContentType());
                assertEquals(statement.getSignedJWT().serialize(), httpResponse.getBody());

                response = HistoricalKeysSuccessResponse.parse(httpResponse);
                assertEquals(statement.getSignedJWT().serialize(), response.getStatement().getSignedJWT().serialize());
        }

	@Test
	void parseWithInvalidStatus() {
                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_BAD_REQUEST); // 400 Bad Request
                httpResponse.setEntityContentType(HistoricalKeysStatement.CONTENT_TYPE);
                httpResponse.setBody("dummy-body");

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (com.nimbusds.oauth2.sdk.ParseException e) {
                        assertEquals("Unexpected HTTP status code 400, must be [200]", e.getMessage());
                }
        }

	@Test
	void parseWithInvalidContentType() throws Exception {

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(ISS, IAT, PAYLOAD_JWK_SET.getKeys());
                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, SIGNING_RSA_JWK);

                HTTPResponse httpResponse = new HTTPResponse(HTTPResponse.SC_OK);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JWT);
                httpResponse.setBody(statement.getSignedJWT().serialize());

                try {
                        HistoricalKeysSuccessResponse.parse(httpResponse);
                        fail();
                } catch (com.nimbusds.oauth2.sdk.ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/jwk-set+jwt, received application/jwt", e.getMessage());
                }
        }
}
