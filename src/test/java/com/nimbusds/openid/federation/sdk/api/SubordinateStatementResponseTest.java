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


import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;


class SubordinateStatementResponseTest {


        @Test
        void parseSuccess()
                throws Exception {

                SubordinateStatement ss = SubordinateStatementSuccessResponseTest.createSignedSubordinateStatement();
                SubordinateStatementSuccessResponse response = new SubordinateStatementSuccessResponse(ss);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = SubordinateStatementResponse.parse(httpResponse).toSuccessResponse();
                assertEquals(ss.getSignedJWT().serialize(), response.getStatement().getSignedJWT().serialize());
        }


        @Test
        void parseError()
                throws Exception {

                ErrorObject error = new ErrorObject(
                        "invalid_request",
                        "Missing required iss (issuer) request parameter")
                        .setHTTPStatusCode(400);

                SubordinateStatementErrorResponse response = new SubordinateStatementErrorResponse(error);
                HTTPResponse httpResponse = response.toHTTPResponse();

                response = SubordinateStatementResponse.parse(httpResponse).toErrorResponse();
                assertEquals(error.toJSONObject(), response.getErrorObject().toJSONObject());
                assertFalse(response.indicatesSuccess());
        }
}
