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


import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.federation.sdk.entities.HistoricalKeysStatement;
import com.nimbusds.openid.federation.sdk.entities.HistoricalKeysStatementClaimsSet;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static com.nimbusds.openid.federation.sdk.api.HistoricalKeysSuccessResponseTest.PAYLOAD_JWK_SET;
import static com.nimbusds.openid.federation.sdk.api.HistoricalKeysSuccessResponseTest.SIGNING_RSA_JWK;
import static org.junit.jupiter.api.Assertions.*;


class HistoricalKeysResponseTest {


        @Test
        void parseSuccess()
                throws Exception {

                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(
                        new Issuer("https://abc-federation.c2id.com"),
                        DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(new Date())),
                        PAYLOAD_JWK_SET.getKeys());
                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, SIGNING_RSA_JWK);
                HistoricalKeysSuccessResponse response = new HistoricalKeysSuccessResponse(statement);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = HistoricalKeysResponse.parse(httpResponse).toSuccessResponse();
                assertEquals(statement.getSignedJWT().serialize(), response.getStatement().getSignedJWT().serialize());
        }


        @Test
        void parseError()
                throws Exception {

                ErrorObject error = new ErrorObject(
                        "invalid_request",
                        "Missing required iss (issuer) request parameter")
                        .setHTTPStatusCode(400);

                HistoricalKeysErrorResponse response = new HistoricalKeysErrorResponse(error);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = HistoricalKeysResponse.parse(httpResponse).toErrorResponse();
                assertEquals(error.toJSONObject(), response.getErrorObject().toJSONObject());
                assertFalse(response.indicatesSuccess());
        }


        @Test
        void toSuccessResponseOnErrorResponseThrowsClassCastException()
                throws Exception {
                ErrorObject error = new ErrorObject(
                        "invalid_request",
                        "Missing required iss (issuer) request parameter")
                        .setHTTPStatusCode(400);
                HTTPResponse httpResponse = new HistoricalKeysErrorResponse(error).toHTTPResponse();
                HistoricalKeysResponse parsed = HistoricalKeysResponse.parse(httpResponse);
                assertFalse(parsed.indicatesSuccess());
                assertThrows(ClassCastException.class, ()->

                        // Calling the wrong cast on an error response must fail fast
                        parsed.toSuccessResponse());
        }


        @Test
        void toErrorResponseOnSuccessResponseThrowsClassCastException()
                throws Exception {
                HistoricalKeysStatementClaimsSet claimsSet = new HistoricalKeysStatementClaimsSet(
                        new Issuer("https://abc-federation.c2id.com"),
                        DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(new Date())),
                        PAYLOAD_JWK_SET.getKeys());
                HistoricalKeysStatement statement = HistoricalKeysStatement.sign(claimsSet, SIGNING_RSA_JWK);
                HTTPResponse httpResponse = new HistoricalKeysSuccessResponse(statement).toHTTPResponse();
                HistoricalKeysResponse parsed = HistoricalKeysResponse.parse(httpResponse);
                assertThrows(ClassCastException.class, ()->

                        // Calling the wrong cast on a success response must fail fast
                        parsed.toErrorResponse());
        }
}
