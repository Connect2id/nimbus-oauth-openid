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

package com.nimbusds.openid.federation.sdk.trust.marks;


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
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkStatusStatementTest {


        private static final RSAKey STATUS_SIGNING_JWK;


        private static final RSAKey WRONG_SIGNING_JWK;


        private static final JWKSet STATUS_JWK_SET;


        private static final EntityID ISSUER_ID = new EntityID("https://abc-federation.c2id.com");


        private static final EntityID SUBJECT_ID = new EntityID("https://rp.example.com");


        private static final TrustMarkType TM_TYPE = new TrustMarkType("https://abs-federation.c2id.com/trust-marks/gold");


        private static final Date IAT = DateUtils.nowWithSecondsPrecision();


        private static final TrustMark TRUST_MARK;


        static {
                try {
                        STATUS_SIGNING_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("s1")
                                .generate();
                        STATUS_JWK_SET = new JWKSet(STATUS_SIGNING_JWK.toPublicJWK());

                        WRONG_SIGNING_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("w1")
                                .generate();

                        TRUST_MARK = signedTrustMark(ISSUER_ID, SUBJECT_ID, STATUS_SIGNING_JWK, -10, 3600L, TM_TYPE);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static TrustMark signedTrustMark(final EntityID issuerID,
                                                 final EntityID subjectID,
                                                 final RSAKey signingJWK,
                                                 final long iatOffsetSeconds,
                                                 final Long expOffsetSeconds,
                                                 final TrustMarkType type)
                throws JOSEException {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS + iatOffsetSeconds);
                Date exp = expOffsetSeconds != null
                        ? DateUtils.fromSecondsSinceEpoch(nowTS + expOffsetSeconds)
                        : null;

                TrustMarkClaimsSet claims = new TrustMarkClaimsSet(
                        new Issuer(issuerID.getValue()),
                        new Subject(subjectID.getValue()),
                        type,
                        iat,
                        exp);

                return TrustMark.sign(claims, signingJWK);
        }


        @Test
        void constants() {

                assertEquals(
                        TrustMarkStatusStatement.JOSE_OBJECT_TYPE, new JOSEObjectType("trust-mark-status-response+jwt"));
                assertEquals("application/trust-mark-status-response+jwt",
                             TrustMarkStatusStatement.CONTENT_TYPE.toString());
        }


        @Test
        void lifeCycle()
                throws Exception {

                TrustMarkStatusClaimsSet claimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER_ID.toIssuer(),
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE);

                TrustMarkStatusStatement statement = TrustMarkStatusStatement.sign(claimsSet, STATUS_SIGNING_JWK);

                assertEquals(claimsSet.toJWTClaimsSet(), statement.getClaimsSet().toJWTClaimsSet());

                SignedJWT jwt = statement.getSignedJWT();
                assertEquals(JWSAlgorithm.RS256, jwt.getHeader().getAlgorithm());
                assertEquals(TrustMarkStatusStatement.JOSE_OBJECT_TYPE, jwt.getHeader().getType());
                assertEquals(STATUS_SIGNING_JWK.getKeyID(), jwt.getHeader().getKeyID());

                statement = TrustMarkStatusStatement.parse(jwt.serialize());
                assertEquals(claimsSet.toJWTClaimsSet(), statement.getClaimsSet().toJWTClaimsSet());
                assertEquals(jwt.serialize(), statement.getSignedJWT().serialize());

                statement.verifySignature(STATUS_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        @Test
        void lifeCyclePS256()
                throws Exception {

                TrustMarkStatusClaimsSet claimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER_ID.toIssuer(),
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.EXPIRED);

                TrustMarkStatusStatement statement = TrustMarkStatusStatement.sign(
                        claimsSet, STATUS_SIGNING_JWK, JWSAlgorithm.PS256);

                SignedJWT jwt = statement.getSignedJWT();
                assertEquals(JWSAlgorithm.PS256, jwt.getHeader().getAlgorithm());

                statement = TrustMarkStatusStatement.parse(jwt.serialize());
                assertEquals(TrustMarkStatus.EXPIRED, statement.getClaimsSet().getStatus());
                statement.verifySignature(STATUS_JWK_SET, Collections.singletonList(JWSAlgorithm.PS256));
        }


        @Test
        void signRequireKeyID() {

                TrustMarkStatusClaimsSet claimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER_ID.toIssuer(),
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE);

                RSAKey keyWithoutID = new RSAKey.Builder(STATUS_SIGNING_JWK)
                        .keyID(null)
                        .build();

                try {
                        TrustMarkStatusStatement.sign(claimsSet, keyWithoutID, JWSAlgorithm.RS512);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("The signing JWK must include a kid", e.getMessage());
                }
        }


        @Test
        void parseIllegalJWT() {

                try {
                        TrustMarkStatusStatement.parse("abc");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark status statement: Invalid serialized unsecured/JWS/JWE object: Missing part delimiters",
                                     e.getMessage());
                }
        }


        @Test
        void parseWrongJOSEType()
                throws Exception {

                try {
                        TrustMarkStatusStatement.parse(TRUST_MARK.getSignedJWT());
                        fail();
                } catch (ParseException e) {
                        assertTrue(e.getMessage().startsWith("Invalid trust mark status statement:"));
                }
        }


        @Test
        void verifyInvalidSignature()
                throws Exception {

                TrustMarkStatusClaimsSet claimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER_ID.toIssuer(),
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE);

                TrustMarkStatusStatement statement = TrustMarkStatusStatement.sign(
                        claimsSet,
                        WRONG_SIGNING_JWK,
                        JWSAlgorithm.RS256);

                statement = TrustMarkStatusStatement.parse(statement.getSignedJWT().serialize());

                try {
                        statement.verifySignature(STATUS_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found",
                                     e.getMessage());
                }
        }
}
