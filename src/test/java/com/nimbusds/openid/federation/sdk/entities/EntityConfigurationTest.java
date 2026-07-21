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

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import org.junit.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Set;

import static org.junit.Assert.*;

public class EntityConfigurationTest {

        private static final EntityID SUPERIOR_ID = new EntityID("https://int.example.com");
        private static final Issuer ISS = new Issuer("https://rp.example.com");
        private static final Subject SUB = new Subject(ISS.getValue());
        private static final Date IAT = DateUtils.nowWithSecondsPrecision();
        private static final Date EXP = new Date(IAT.getTime() + 60*60*1000);
        private static final RSAKey RSA_JWK;
        private static final RSAKey RSA_JWK_OLD;
        private static final JWKSet RP_JWK_SET;
        private static final OIDCClientInformation RP_INFO;

        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(4096)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                        RSA_JWK_OLD = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                } catch (Exception e) {
                        throw new RuntimeException(e);
                }

                RP_JWK_SET = new JWKSet(Arrays.asList((JWK) RSA_JWK,  RSA_JWK_OLD));

                OIDCClientMetadata clientMetadata = new OIDCClientMetadata();
                clientMetadata.setRedirectionURI(URI.create("https://rp.example.com/callback"));
                clientMetadata.applyDefaults();
                RP_INFO = new OIDCClientInformation(
                        new ClientID(ISS.getValue()),
                        clientMetadata
                );

        }

        @Test
        public void testRejectSignWhenSigningJWKNotPresentInJWKSet() {

                // RP creates its own EC
                JWKSet jwkSet = new JWKSet(RSA_JWK_OLD);

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, jwkSet.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                try {
                        EntityConfiguration.sign(claimsSet, RSA_JWK);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("Signing JWK must be present in the entity configuration JWK set", e.getMessage());
                }
        }

        @Test
        public void testRoundTrip() throws JOSEException, ParseException, BadJOSEException {

                // RP creates its own EC
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));
                claimsSet.setMetadata(EntityType.OPENID_RELYING_PARTY, RP_INFO.toJSONObject());

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);

                String jwtString = ec.getSignedJWT().serialize();

                // Some IdP receives the EC of the RP
                EntityConfiguration parsedEC = EntityConfiguration.parse(jwtString);

                // Verify signature of self-signed EC
                Base64URL jwkThumbprint = parsedEC.verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                assertEquals(RSA_JWK.computeThumbprint(), jwkThumbprint);

                EntityConfigurationClaimsSet receivedClaimsSet = parsedEC.getClaimsSet();
                assertEquals(claimsSet, receivedClaimsSet);
        }


        @Test
        public void testParseIllegalJWT() {

                try {
                        EntityConfiguration.parse("a.b.c");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid entity configuration: Invalid JWS header: Invalid JSON object", e.getMessage());
                }
        }


        @Test
        public void testIllegalClaimsSet() throws ParseException, JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWTClaimsSet brokenJWTClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .subject(null)
                        .build();
                assertNull(brokenJWTClaimsSet.getClaims().get("sub"));

                SignedJWT jwt = JWTUtils.sign(RSA_JWK, JWSAlgorithm.RS256, EntityConfiguration.JOSE_OBJECT_TYPE, brokenJWTClaimsSet);
                String jwtString = jwt.serialize();

                try {
                        EntityConfiguration.parse(jwtString);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal entity configuration: Missing or invalid sub", e.getMessage());
                }
        }

        @Test
        public void testInvalidSignature() throws JOSEException, java.text.ParseException, ParseException {

                // RP creates its own EC
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);

                String jwtString = ec.getSignedJWT().serialize();

                Base64URL[] jwtParts = JWSObject.split(jwtString);
                assertEquals(3,  jwtParts.length);

                jwtParts[2] = new Base64URL("abc123");

                jwtString = jwtParts[0] + "." + jwtParts[1] + "." + jwtParts[2];

                EntityConfiguration parsedEC = EntityConfiguration.parse(jwtString);

                try {
                        parsedEC.verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Invalid signature", e.getMessage());
                }
        }


        @Test
        public void testMissingKeyID() throws ParseException, JOSEException {

                // RP creates its own EC
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));
                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .type(EntityConfiguration.JOSE_OBJECT_TYPE)
                        .build();

                SignedJWT jwt = new SignedJWT(jwsHeader, jwtClaimsSet);
                jwt.sign(new RSASSASigner(RSA_JWK));
                String  jwtString = jwt.serialize();

                try {
                        EntityConfiguration.parse(jwtString);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal entity configuration: Missing JWT kid (key ID) header", e.getMessage());
                }
        }


        @Test
        public void testMissingType() throws ParseException, JOSEException {

                // RP creates its own EC
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));
                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(RSA_JWK.getKeyID())
                        .build();

                SignedJWT jwt = new SignedJWT(jwsHeader, jwtClaimsSet);
                jwt.sign(new RSASSASigner(RSA_JWK));
                String  jwtString = jwt.serialize();

                try {
                        EntityConfiguration.parse(jwtString);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal entity configuration: Invalid or missing JWT typ (type) header", e.getMessage());
                }
        }


        @Test
        public void testVerifySignatureWithoutJWKSet() throws JOSEException, ParseException {

                // Create claims set without JWK set
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, null);
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                SignedJWT jwt = JWTUtils.sign(RSA_JWK, JWSAlgorithm.RS256, EntityConfiguration.JOSE_OBJECT_TYPE, jwtClaimsSet);

                EntityConfiguration ec = EntityConfiguration.parse(jwt);

                try {
                        ec.verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Entity configuration claims set does not contain a JWK set", e.getMessage());
                }
        }


        @Test
        public void testSignWithExplicitAlgorithm() throws JOSEException, BadJOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK, JWSAlgorithm.RS256);

                assertNotNull(ec);
                assertEquals(JWSAlgorithm.RS256, ec.getSignedJWT().getHeader().getAlgorithm());

                // Verify signature
                Base64URL jwkThumbprint = ec.verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                assertEquals(RSA_JWK.computeThumbprint(), jwkThumbprint);
        }


        @Test
        public void testUnsupportedJWSAlgorithm() throws ParseException, JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                JWSAlgorithm jwsAlg = new JWSAlgorithm("unsupported-jws-alg");
                JWSHeader jwsHeader = new JWSHeader.Builder(jwsAlg)
                        .type(EntityConfiguration.JOSE_OBJECT_TYPE)
                        .keyID("1")
                        .build();

                SignedJWT ecJWT = new SignedJWT(jwsHeader, jwtClaimsSet);
                ecJWT.sign(new JWSSigner() {
                        @Override
                        public Base64URL sign(JWSHeader header, byte[] signingInput) {
                                return new Base64URL("unsupported+signature+xyz");
                        }

                        @Override
                        public Set<JWSAlgorithm> supportedJWSAlgorithms() {
                                return Collections.singleton(jwsAlg);
                        }

                        @Override
                        public JCAContext getJCAContext() {
                                return null;
                        }
                });

                EntityConfiguration parsedEC = EntityConfiguration.parse(ecJWT.serialize());
                try {
                        parsedEC.verifySignature(RP_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: JWS algorithm not permitted: unsupported-jws-alg", e.getMessage());
                }
        }

        @Test
        public void testGetClaimsSet() throws JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);

                EntityConfigurationClaimsSet retrievedClaimsSet = ec.getClaimsSet();

                assertNotNull(retrievedClaimsSet);
                assertEquals(claimsSet, retrievedClaimsSet);
                assertEquals(SUB, retrievedClaimsSet.getSubject());
                assertEquals(IAT, retrievedClaimsSet.getIssueTime());
                assertEquals(EXP, retrievedClaimsSet.getExpirationTime());
                assertEquals(RP_JWK_SET.toPublicJWKSet().toJSONObject(), retrievedClaimsSet.getJWKSet().toJSONObject());
        }


        @Test
        public void testEquals_sameInstance() throws JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);

                assertEquals(ec, ec);
                assertEquals(ec.hashCode(), ec.hashCode());
        }


        @Test
        public void testEquals_null() throws JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);

                assertFalse(ec.equals(null));
        }


        @Test
        public void testEquals_sameSerializedJWT() throws JOSEException, ParseException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);
                EntityConfiguration parsedEC = EntityConfiguration.parse(ec.getSignedJWT().serialize());

                assertEquals(ec, parsedEC);
                assertEquals(parsedEC, ec);
                assertEquals(ec.hashCode(), parsedEC.hashCode());
        }


        @Test
        public void testEquals_differentObjectType() throws JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec = EntityConfiguration.sign(claimsSet, RSA_JWK);

                assertFalse(ec.equals(ec.getSignedJWT().serialize()));
        }


        @Test
        public void testEquals_differentSerializedJWT() throws JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec1 = EntityConfiguration.sign(claimsSet, RSA_JWK);

                EntityConfigurationClaimsSet otherClaimsSet = new EntityConfigurationClaimsSet(
                        SUB,
                        new Date(IAT.getTime() + 1000L),
                        EXP,
                        RP_JWK_SET.toPublicJWKSet());
                otherClaimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec2 = EntityConfiguration.sign(otherClaimsSet, RSA_JWK);

                assertFalse(ec1.equals(ec2));
                assertFalse(ec2.equals(ec1));
        }


        @Test
        public void testEquals_sameClaimsSignedTwice() throws JOSEException {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(SUB, IAT, EXP, RP_JWK_SET.toPublicJWKSet());
                claimsSet.setAuthorityHints(Collections.singletonList(SUPERIOR_ID));

                EntityConfiguration ec1 = EntityConfiguration.sign(claimsSet, RSA_JWK);
                EntityConfiguration ec2 = EntityConfiguration.sign(claimsSet, RSA_JWK);

                assertEquals(ec1, ec2);
                assertEquals(ec1.hashCode(), ec2.hashCode());
        }
}