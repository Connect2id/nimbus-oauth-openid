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

package com.nimbusds.openid.federation.sdk.entities;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.Test;

import java.util.Date;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assertions.assertEquals;

class EntityStatementTest {

        private static final RSAKey RSA_JWK;
        private static final RSAKey SUPERIOR_RSA_JWK;
        private static final JWKSet JWK_SET;
        private static final Date IAT = DateUtils.nowWithSecondsPrecision();
        private static final Date EXP = new Date(IAT.getTime() + 60 * 60 * 1000);

        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(2048)
                                        .keyIDFromThumbprint(true)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .generate();
                        SUPERIOR_RSA_JWK = new RSAKeyGenerator(2048)
                                        .keyIDFromThumbprint(true)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .generate();
                        JWK_SET = new JWKSet(RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }

        private static SignedJWT signWith(final JOSEObjectType type, final JWTClaimsSet claimsSet) throws Exception {

                SignedJWT jwt = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256)
                                                .type(type)
                                                .keyID(RSA_JWK.getKeyID())
                                                .build(),
                                claimsSet);
                jwt.sign(new RSASSASigner(RSA_JWK));
                return jwt;
        }

	@Test
	void parseDispatchesToEntityConfiguration() throws Exception {

                EntityID entity = new EntityID("https://op.example.com");
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                                entity, IAT, EXP, JWK_SET.toPublicJWKSet());

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);

                EntityStatement statement = EntityStatement.parse(ec.getSignedJWT());

		assertInstanceOf(EntityConfiguration.class, statement);
                assertEquals(entity.getValue(), statement.getClaimsSet().getIssuer().getValue());
                assertEquals(entity.getValue(), statement.getClaimsSet().getSubject().getValue());
        }

	@Test
	void parseDispatchesToSubordinateStatement() throws Exception {

                Issuer iss = new Issuer("https://int.example.com");
                Subject sub = new Subject("https://rp.example.com");
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                                iss, sub, IAT, EXP, JWK_SET.toPublicJWKSet());

                SubordinateStatement ss = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);

                EntityStatement statement = EntityStatement.parse(ss.getSignedJWT());

		assertInstanceOf(SubordinateStatement.class, statement);
                assertEquals(iss.getValue(), statement.getClaimsSet().getIssuer().getValue());
                assertEquals(sub.getValue(), statement.getClaimsSet().getSubject().getValue());
        }

	@Test
	void parseRejectWrongType() throws Exception {

                SignedJWT jwt = signWith(
                                new JOSEObjectType("wrong+jwt"),
                                new JWTClaimsSet.Builder()
                                                .issuer("https://op.example.com")
                                                .subject("https://op.example.com")
                                                .build());

                try {
                        EntityStatement.parse(jwt);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid entity statement: Invalid or missing JWT typ (type) header",
                                        e.getMessage());
                }
        }

	@Test
	void parseRejectMissingIssuer() throws Exception {

                SignedJWT jwt = signWith(
                                EntityStatement.JOSE_OBJECT_TYPE,
                                new JWTClaimsSet.Builder()
                                                .subject("https://op.example.com")
                                                .build());

                try {
                        EntityStatement.parse(jwt);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid entity statement: Missing or invalid iss", e.getMessage());
                }
        }

	@Test
	void parseRejectMissingSubject() throws Exception {

                SignedJWT jwt = signWith(
                                EntityStatement.JOSE_OBJECT_TYPE,
                                new JWTClaimsSet.Builder()
                                                .issuer("https://op.example.com")
                                                .build());

                try {
                        EntityStatement.parse(jwt);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid entity statement: Missing or invalid sub", e.getMessage());
                }
        }

	@Test
	void parseRejectMalformedString() {

                try {
                        EntityStatement.parse("a.b.c");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid entity statement: Invalid JWS header: Invalid JSON object",
                                        e.getMessage());
                }
        }

	@Test
	void entityConfigurationEqualsAndHashCodeBasedOnSerializedJWT() throws Exception {

                EntityID entity = new EntityID("https://op.example.com");
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                                entity, IAT, EXP, JWK_SET.toPublicJWKSet());

                EntityConfiguration ec1 = EntityConfiguration.sign(claimsSet, RSA_JWK);
                EntityConfiguration ec2 = EntityConfiguration.parse(ec1.getSignedJWT().serialize());

                assertEquals(ec1, ec2);
                assertEquals(ec1.hashCode(), ec2.hashCode());
                assertNotEquals(ec1, SubordinateStatement.sign(
                                new SubordinateStatementClaimsSet(
                                                new Issuer("https://ta.example.com"),
                                                new Subject("https://rp.example.com"),
                                                IAT, EXP, JWK_SET.toPublicJWKSet()),
                                SUPERIOR_RSA_JWK));
        }

	@Test
	void subordinateStatementEqualsAndHashCodeBasedOnSerializedJWT() throws Exception {

                Issuer iss = new Issuer("https://int.example.com");
                Subject sub = new Subject("https://rp.example.com");
                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                                iss, sub, IAT, EXP, JWK_SET.toPublicJWKSet());

                SubordinateStatement ss1 = SubordinateStatement.sign(claimsSet, SUPERIOR_RSA_JWK);
                SubordinateStatement ss2 = SubordinateStatement.parse(ss1.getSignedJWT().serialize());

                assertEquals(ss1, ss2);
                assertEquals(ss1.hashCode(), ss2.hashCode());
        }
}
