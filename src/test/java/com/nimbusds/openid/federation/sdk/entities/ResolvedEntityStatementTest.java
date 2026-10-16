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


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.registration.ClientRegistrationType;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import com.nimbusds.openid.federation.sdk.trust.TrustChainTest;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMark;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


public class ResolvedEntityStatementTest {


        public static final RSAKey RSA_JWK;


        public static final JWKSet SIMPLE_JWK_SET;


        private static final Issuer ISS = new Issuer("https://abc-federation.c2id.com");


        private static final Subject SUB = new Subject("https://op.c2id.com");


        private static final Date NOW = new Date();


        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW));


        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW) + 3600);


        private static final OIDCProviderMetadata OP_METADATA = new OIDCProviderMetadata(
                new Issuer(SUB),
                Collections.singletonList(SubjectType.PAIRWISE),
                Collections.singletonList(ClientRegistrationType.AUTOMATIC),
                null,
                URI.create("https://op.c2id.com/jwks.jwt"),
                null);


        private static final Map<EntityType, JSONObject> METADATA = new HashMap<>();


        private static final TrustChain TRUST_CHAIN = TrustChainTest.createSampleTrustChain();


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
                METADATA.put(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
        }


        @Test
        void typeConstant() {

                assertEquals(ResolvedEntityStatement.JOSE_OBJECT_TYPE, new JOSEObjectType("resolve-response+jwt"));
                assertEquals(ResolvedEntityStatement.CONTENT_TYPE, new ContentType("application", "resolve-response+jwt"));
        }


        @Test
        void lifeCycleDefaultJWSAlg()
                throws Exception {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                ResolvedEntityStatement resolveStatement = ResolvedEntityStatement.sign(claimsSet, RSA_JWK);

                assertEquals(claimsSet, resolveStatement.getClaimsSet());

                SignedJWT jwt = resolveStatement.getSignedJWT();
                assertEquals(JWSAlgorithm.RS256, jwt.getHeader().getAlgorithm());
                assertEquals(ResolvedEntityStatement.JOSE_OBJECT_TYPE, jwt.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), jwt.getHeader().getKeyID());
                assertNull(resolveStatement.getIssuerTrustChain());
                assertEquals(3, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJWTClaimsSet(), jwt.getJWTClaimsSet());

                assertEquals(RSA_JWK.computeThumbprint(), resolveStatement.verifySignature(SIMPLE_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));

                resolveStatement = ResolvedEntityStatement.parse(jwt.serialize());

                assertEquals(claimsSet, resolveStatement.getClaimsSet());
                assertNull(resolveStatement.getIssuerTrustChain());

                assertEquals(RSA_JWK.computeThumbprint(), resolveStatement.verifySignature(SIMPLE_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));
        }


        @Test
        void lifeCycleExplicitJWSAlg()
                throws Exception {

                JWSAlgorithm alg = JWSAlgorithm.PS256;

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                ResolvedEntityStatement resolveStatement = ResolvedEntityStatement.sign(claimsSet, RSA_JWK, alg);

                assertEquals(claimsSet, resolveStatement.getClaimsSet());

                SignedJWT jwt = resolveStatement.getSignedJWT();
                assertEquals(alg, jwt.getHeader().getAlgorithm());
                assertEquals(ResolvedEntityStatement.JOSE_OBJECT_TYPE, jwt.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), jwt.getHeader().getKeyID());
                assertNull(resolveStatement.getIssuerTrustChain());
                assertEquals(3, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJWTClaimsSet(), jwt.getJWTClaimsSet());

                assertEquals(RSA_JWK.computeThumbprint(), resolveStatement.verifySignature(SIMPLE_JWK_SET, Collections.singletonList(alg)));

                resolveStatement = ResolvedEntityStatement.parse(jwt.serialize());

                assertEquals(claimsSet, resolveStatement.getClaimsSet());
                assertNull(resolveStatement.getIssuerTrustChain());

                assertEquals(RSA_JWK.computeThumbprint(), resolveStatement.verifySignature(SIMPLE_JWK_SET, Collections.singletonList(alg)));
        }


        @Test
        void lifeCycleWithIssuerTrustChain()
                throws Exception {

                JWSAlgorithm alg = JWSAlgorithm.PS256;

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                ResolvedEntityStatement resolveStatement = ResolvedEntityStatement.sign(
                        claimsSet,
                        TRUST_CHAIN,
                        RSA_JWK,
                        alg);

                assertEquals(claimsSet, resolveStatement.getClaimsSet());
                assertEquals(TRUST_CHAIN, resolveStatement.getIssuerTrustChain());

                SignedJWT jwt = resolveStatement.getSignedJWT();
                assertEquals(alg, jwt.getHeader().getAlgorithm());
                assertEquals(ResolvedEntityStatement.JOSE_OBJECT_TYPE, jwt.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), jwt.getHeader().getKeyID());
                assertEquals(TRUST_CHAIN.toSerializedJWTs(), jwt.getHeader().getCustomParam("trust_chain"));
                assertEquals(4, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJWTClaimsSet(), jwt.getJWTClaimsSet());

                assertEquals(RSA_JWK.computeThumbprint(), resolveStatement.verifySignature(SIMPLE_JWK_SET, Collections.singletonList(alg)));

                resolveStatement = ResolvedEntityStatement.parse(jwt.serialize());

                assertEquals(claimsSet, resolveStatement.getClaimsSet());
                assertEquals(TRUST_CHAIN, resolveStatement.getIssuerTrustChain());

                assertEquals(RSA_JWK.computeThumbprint(), resolveStatement.verifySignature(SIMPLE_JWK_SET, Collections.singletonList(alg)));
        }


        @Test
        void signWithNullIssuerTrustChain()
                throws Exception {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                ResolvedEntityStatement resolveStatement = ResolvedEntityStatement.sign(
                        claimsSet,
                        null,
                        RSA_JWK,
                        JWSAlgorithm.RS256);

                assertNull(resolveStatement.getIssuerTrustChain());

                SignedJWT jwt = resolveStatement.getSignedJWT();
                assertEquals(JWSAlgorithm.RS256, jwt.getHeader().getAlgorithm());
                assertEquals(ResolvedEntityStatement.JOSE_OBJECT_TYPE, jwt.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), jwt.getHeader().getKeyID());
                assertNull(jwt.getHeader().getCustomParam("trust_chain"));
                assertEquals(3, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJWTClaimsSet(), jwt.getJWTClaimsSet());
                assertEquals(RSA_JWK.computeThumbprint(), resolveStatement.verifySignature(SIMPLE_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS));
        }


        @Test
        void signRequireKeyID() {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                RSAKey keyWithoutID = new RSAKey.Builder(RSA_JWK)
                        .keyID(null)
                        .build();

                try {
                        ResolvedEntityStatement.sign(claimsSet, keyWithoutID, JWSAlgorithm.RS512);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The signing JWK must include a kid", e.getMessage());
                }
        }


        @Test
        void signWithIssuerTrustChainRequireKeyID() {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                RSAKey keyWithoutID = new RSAKey.Builder(RSA_JWK)
                        .keyID(null)
                        .build();

                try {
                        ResolvedEntityStatement.sign(claimsSet, TRUST_CHAIN, keyWithoutID, JWSAlgorithm.RS512);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The signing JWK must include a kid", e.getMessage());
                }
        }


        @Test
        void invalidSignatureSignature()
                throws Exception {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID(RSA_JWK.getKeyID()) // copy kid
                        .generate();

                ResolvedEntityStatement resolveStatement = ResolvedEntityStatement.sign(claimsSet, rsaJWK); // sign with non-registered key

                try {
                        ResolvedEntityStatement.parse(resolveStatement.getSignedJWT().serialize()).verifySignature(SIMPLE_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Invalid signature", e.getMessage());
                }
        }


        @Test
        void parseNotJWT() {

                try {
                        ResolvedEntityStatement.parse("invalid-jwt");
                        fail();
                } catch (com.nimbusds.oauth2.sdk.ParseException e) {
                        assertEquals("Invalid resolved entity statement: Invalid serialized unsecured/JWS/JWE object: Missing part delimiters", e.getMessage());
                }
        }


        @Test
        void parseWrongJOSEType()
                throws Exception {

                TrustMarkClaimsSet tmClaims = new TrustMarkClaimsSet(
                        ISS,
                        SUB,
                        new TrustMarkType("https://tm.example.com/badge"),
                        IAT,
                        EXP);
                TrustMark trustMark = TrustMark.sign(tmClaims, RSA_JWK);

                try {
                        ResolvedEntityStatement.parse(trustMark.getSignedJWT());
                        fail();
                } catch (com.nimbusds.oauth2.sdk.ParseException e) {
                        assertTrue(e.getMessage().startsWith("Invalid resolve statement:"));
                }
        }
}
