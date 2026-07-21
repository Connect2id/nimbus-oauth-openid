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
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


public class ExplicitClientRegistrationSuccessResponseTest {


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
        void lifeCycle()
                throws Exception {

                ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
                ExplicitClientRegistrationStatement statement = ExplicitClientRegistrationStatement.sign(claimsSet, OP_RSA_JWK);

                ExplicitClientRegistrationSuccessResponse response = new ExplicitClientRegistrationSuccessResponse(statement);
                assertEquals(response.getStatement(), statement);
                assertTrue(response.indicatesSuccess());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(ExplicitClientRegistrationStatement.CONTENT_TYPE, httpResponse.getEntityContentType());
                assertEquals(statement.getSignedJWT().serialize(), httpResponse.getBody());

                response = ExplicitClientRegistrationSuccessResponse.parse(httpResponse);
                assertEquals(response.getStatement().getSignedJWT().serialize(), statement.getSignedJWT().serialize());
                assertTrue(response.indicatesSuccess());
        }


        @Test
        void parseRejectNotOK() {

                try {
                        ExplicitClientRegistrationSuccessResponse.parse(new HTTPResponse(400));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code 400, must be [200]", e.getMessage());
                }
        }


        @Test
        void parseMissingContentType()
                throws Exception {

                ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
                ExplicitClientRegistrationStatement statement = ExplicitClientRegistrationStatement.sign(claimsSet, OP_RSA_JWK);

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setBody(statement.getSignedJWT().serialize());

                try {
                        ExplicitClientRegistrationSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing HTTP Content-Type header", e.getMessage());
                }
        }


        @Test
        void parseInvalidJWT() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ExplicitClientRegistrationStatement.CONTENT_TYPE);
                httpResponse.setBody("invalid-jwt-string");

                try {
                        ExplicitClientRegistrationSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWT serialization: Missing dot delimiter(s)", e.getMessage());
                }
        }


        @Test
        void parseEmptyBody() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ExplicitClientRegistrationStatement.CONTENT_TYPE);
                httpResponse.setBody("");

                try {
                        ExplicitClientRegistrationSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or empty HTTP message body", e.getMessage());
                }
        }


        @Test
        void constructorNullStatement() {
                assertThrows(NullPointerException.class, ()->{

                        new ExplicitClientRegistrationSuccessResponse(null);
                });
        }


        @Test
        void parseNullHTTPResponse()
                throws Exception {
                assertThrows(NullPointerException.class, ()->

                        ExplicitClientRegistrationSuccessResponse.parse(null));
        }


        @Test
        void parseIncorrectContentType()
                throws Exception {

                ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
                ExplicitClientRegistrationStatement statement = ExplicitClientRegistrationStatement.sign(claimsSet, OP_RSA_JWK);

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JWT);
                httpResponse.setBody(statement.getSignedJWT().serialize());

                try {
                        ExplicitClientRegistrationSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/explicit-registration-response+jwt, received application/jwt", e.getMessage());
                }
        }
}