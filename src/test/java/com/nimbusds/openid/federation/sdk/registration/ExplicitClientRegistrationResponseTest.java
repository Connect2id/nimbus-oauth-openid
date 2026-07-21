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

package com.nimbusds.openid.federation.sdk.registration;

import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.api.FederationAPIError;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


public class ExplicitClientRegistrationResponseTest {


        static final RSAKey OP_RSA_JWK;


        static final Base64URL OP_RSA_JWK_THUMBPRINT;


        static final JWKSet OP_SIMPLE_JWK_SET;


        static final Issuer OP_ISSUER = new Issuer("https://op.example.com");


        static final Subject RP_SUBJECT = new Subject("https://rp.example.com");


        static final OIDCClientInformation RP_INFO;


        static {
                try {
                        OP_RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        OP_RSA_JWK_THUMBPRINT = OP_RSA_JWK.computeThumbprint();
                        OP_SIMPLE_JWK_SET = new JWKSet(OP_RSA_JWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }

                OIDCClientMetadata clientMetadata = new OIDCClientMetadata();
                clientMetadata.setRedirectionURI(URI.create("https://rp.example.com/callback"));
                clientMetadata.applyDefaults();

                RP_INFO = new OIDCClientInformation(
                        new ClientID("123"),
                        DateUtils.nowWithSecondsPrecision(),
                        clientMetadata,
                        new Secret());
        }


        public static ExplicitClientRegistrationClaimsSet createRegistrationClaimsSet() {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + (3_600_1000 * 24L));

                EntityID trustAnchor = new EntityID("https://federation.example.com");
                EntityID authorityHint = trustAnchor;

                return new ExplicitClientRegistrationClaimsSet(
                        OP_ISSUER,
                        RP_SUBJECT,
                        iat,
                        exp,
                        trustAnchor,
                        authorityHint,
                        RP_INFO);
        }


        @Test
        void lifeCycleSuccess()
                throws Exception {

                ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
                ExplicitClientRegistrationStatement statement = ExplicitClientRegistrationStatement.sign(claimsSet, OP_RSA_JWK);

                ExplicitClientRegistrationResponse response = new ExplicitClientRegistrationSuccessResponse(statement);
                assertEquals(response.toSuccessResponse().getStatement(), statement);
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(ExplicitClientRegistrationStatement.CONTENT_TYPE, httpResponse.getEntityContentType());
                assertEquals(statement.getSignedJWT().serialize(), httpResponse.getBody());

                response = ExplicitClientRegistrationResponse.parse(httpResponse);
                assertEquals(response.toSuccessResponse().getStatement().getSignedJWT().serialize(), statement.getSignedJWT().serialize());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void lifeCycleError()
                throws Exception {

                FederationAPIError error = new FederationAPIError(
                        "server_error",
                        "Server Error")
                        .withStatusCode(500);

                ExplicitClientRegistrationResponse response = new ExplicitClientRegistrationErrorResponse(error);
                assertEquals(error, response.toErrorResponse().getErrorObject());
                assertFalse(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(500, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8", httpResponse.getEntityContentType().toString());
                assertEquals(error.toJSONObject(), httpResponse.getBodyAsJSONObject());

                response = ExplicitClientRegistrationErrorResponse.parse(httpResponse);
                assertEquals(error, response.toErrorResponse().getErrorObject());
                assertFalse(response.indicatesSuccess());
        }


        @Test
        void parseInvalidJWTFormat() {
                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ExplicitClientRegistrationStatement.CONTENT_TYPE);
                httpResponse.setBody("invalid.jwt.format");
                assertThrows(Exception.class, ()->

                        ExplicitClientRegistrationResponse.parse(httpResponse));
        }


        @Test
        void successResponseNullStatement() {
                assertThrows(NullPointerException.class, ()->{

                        new ExplicitClientRegistrationSuccessResponse(null);
                });
        }


        @Test
        void errorResponseNullError() {
                assertThrows(NullPointerException.class, ()->{

                        new ExplicitClientRegistrationErrorResponse(null);
                });
        }


        @Test
        void toSuccessResponseOnErrorResponse() {
                FederationAPIError error = new FederationAPIError("invalid_request", "Invalid request");
                ExplicitClientRegistrationResponse response = new ExplicitClientRegistrationErrorResponse(error);
                assertThrows(ClassCastException.class, ()->

                        response.toSuccessResponse());
        }


        @Test
        void toErrorResponseOnSuccessResponse()
                throws Exception {
                ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
                ExplicitClientRegistrationStatement statement = ExplicitClientRegistrationStatement.sign(claimsSet, OP_RSA_JWK);
                ExplicitClientRegistrationResponse response = new ExplicitClientRegistrationSuccessResponse(statement);
                assertThrows(ClassCastException.class, ()->

                        response.toErrorResponse());
        }


        @Test
        void parseInvalidContentTypeForSuccess() {
                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                httpResponse.setBody("{\"client_id\":\"123\"}");
                assertThrows(Exception.class, ()->

                        ExplicitClientRegistrationResponse.parse(httpResponse));
        }
}