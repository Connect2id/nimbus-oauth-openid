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
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.*;
import org.junit.Test;

import java.net.URI;
import java.util.Collections;
import java.util.Date;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class EntityConfigurationSuccessResponseTest {

        private static final RSAKey RSA_JWK;
        private static final JWKSet SIMPLE_JWK_SET;
        private static final OIDCProviderMetadata OP_METADATA;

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

                OP_METADATA = new OIDCProviderMetadata(
                                new Issuer("https://op.c2id.com"),
                                Collections.singletonList(SubjectType.PAIRWISE),
                                URI.create("https://op.c2id.com/jwks.json"));
                OP_METADATA.setAuthorizationEndpointURI(URI.create("https://op.c2id.com/login"));
                OP_METADATA.setTokenEndpointURI(URI.create("https://op.c2id.com/token"));
                OP_METADATA.applyDefaults();
        }

        @Test
        public void testLifeCycle()
                        throws Exception {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityConfigurationClaimsSet stmt = new EntityConfigurationClaimsSet(
                                new EntityID(OP_METADATA.getIssuer()),
                                iat,
                                exp,
                                SIMPLE_JWK_SET);
                stmt.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());

                EntityConfiguration entityStatement = EntityConfiguration.sign(stmt, RSA_JWK);

                EntityConfigurationSuccessResponse response = new EntityConfigurationSuccessResponse(entityStatement);
                assertTrue(response.indicatesSuccess());

                SignedJWT signedJWT = response.getStatement().getSignedJWT();
                assertEquals(JWSAlgorithm.RS256, signedJWT.getHeader().getAlgorithm());
                assertEquals(stmt.toJWTClaimsSet().getClaims(), signedJWT.getJWTClaimsSet().getClaims());

                response.getStatement().verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                assertEquals(stmt.toJWTClaimsSet().getClaims(),
                                response.getStatement().getClaimsSet().toJWTClaimsSet().getClaims());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(EntityStatement.CONTENT_TYPE.toString(), httpResponse.getEntityContentType().toString());
                assertEquals(signedJWT.serialize(), httpResponse.getContent());

                response = EntityConfigurationResponse.parse(httpResponse).toSuccessResponse();

                assertEquals(signedJWT.serialize(), response.getStatement().getSignedJWT().getParsedString());

                response.getStatement().verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                assertEquals(stmt.toJWTClaimsSet().getClaims(),
                                response.getStatement().getClaimsSet().toJWTClaimsSet().getClaims());
        }

        @Test
        public void testInvalidSignature()
                        throws Exception {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityConfigurationClaimsSet stmt = new EntityConfigurationClaimsSet(
                                new EntityID(OP_METADATA.getIssuer()),
                                iat,
                                exp,
                                SIMPLE_JWK_SET);
                stmt.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());

                RSAKey signingJWK = new RSAKeyGenerator(2048)
                                .keyID(RSA_JWK.getKeyID())
                                .generate();

                SignedJWT signedStatement = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256)
                                                .type(EntityStatement.JOSE_OBJECT_TYPE)
                                                .keyID(signingJWK.getKeyID())
                                                .build(),
                                stmt.toJWTClaimsSet());
                signedStatement.sign(new RSASSASigner(signingJWK));

                EntityConfigurationSuccessResponse response = new EntityConfigurationSuccessResponse(
                                EntityConfiguration.parse(signedStatement));
                HTTPResponse httpResponse = response.toHTTPResponse();
                response = EntityConfigurationResponse.parse(httpResponse).toSuccessResponse();

                try {
                        response.getStatement().verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Invalid signature", e.getMessage());
                }
        }

        @Test
        public void testNotSelfIssued()
                        throws Exception {

                Issuer iss = OP_METADATA.getIssuer();
                Subject sub = new Subject("https://some-host.example.com");

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS - 3600);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS - 1800);

                SubordinateStatementClaimsSet stmt = new SubordinateStatementClaimsSet(
                                iss,
                                sub,
                                iat,
                                exp,
                                SIMPLE_JWK_SET);
                stmt.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());

                RSAKey anotherJWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                SubordinateStatement subordinateStatement = SubordinateStatement.sign(stmt, anotherJWK);

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(EntityStatement.CONTENT_TYPE);
                httpResponse.setBody(subordinateStatement.getSignedJWT().serialize());

                try {
                        EntityConfigurationSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal entity configuration: Entity configuration iss must be equal to sub",
                                        e.getMessage());
                }
        }

        @Test
        public void testExpired()
                        throws Exception {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS - 3600);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS - 1800);

                EntityConfigurationClaimsSet stmt = new EntityConfigurationClaimsSet(
                                new EntityID(OP_METADATA.getIssuer()),
                                iat,
                                exp,
                                SIMPLE_JWK_SET);
                stmt.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());

                EntityConfiguration entityStatement = EntityConfiguration.sign(stmt, RSA_JWK);

                EntityConfigurationSuccessResponse response = new EntityConfigurationSuccessResponse(entityStatement);
                HTTPResponse httpResponse = response.toHTTPResponse();
                response = EntityConfigurationResponse.parse(httpResponse).toSuccessResponse();

                // Expiration ignored
                response.getStatement().verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }

        @Test
        public void testIssueTimeInFuture()
                        throws Exception {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS + 1800);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 3600);

                EntityConfigurationClaimsSet stmt = new EntityConfigurationClaimsSet(
                                new EntityID(OP_METADATA.getIssuer()),
                                iat,
                                exp,
                                SIMPLE_JWK_SET);
                stmt.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());

                EntityConfiguration entityStatement = EntityConfiguration.sign(stmt, RSA_JWK);

                EntityConfigurationSuccessResponse response = new EntityConfigurationSuccessResponse(entityStatement);
                HTTPResponse httpResponse = response.toHTTPResponse();
                response = EntityConfigurationResponse.parse(httpResponse).toSuccessResponse();

                // Issue time in future ignored
                response.getStatement().verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }

        @Test
        public void testParseEmptyEntityBody() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(EntityStatement.CONTENT_TYPE);

                try {
                        EntityConfigurationSuccessResponse.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or empty HTTP message body", e.getMessage());
                }
        }
}