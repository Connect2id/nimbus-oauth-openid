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
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkStatusClaimsSetTest {


        private static final RSAKey TM_SIGNING_JWK;


        private static final EntityID ISSUER_ID = new EntityID("https://abc-federation.c2id.com");


        private static final EntityID SUBJECT_ID = new EntityID("https://rp.example.com");


        private static final TrustMarkType TM_TYPE = new TrustMarkType("https://abs-federation.c2id.com/trust-marks/gold");


        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(1759897995L);


        private static final TrustMark TRUST_MARK;


        static {
                try {
                        TM_SIGNING_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("tm1")
                                .generate();

                        TRUST_MARK = signedTrustMark(ISSUER_ID, SUBJECT_ID, TM_SIGNING_JWK, 0, 3600L, TM_TYPE);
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

                assertEquals("trust_mark", TrustMarkStatusClaimsSet.TRUST_MARK_CLAIM_NAME);
                assertEquals("status", TrustMarkStatusClaimsSet.STATUS_CLAIM_NAME);
        }


        @Test
        void standardClaimNames() {

                assertTrue(TrustMarkStatusClaimsSet.getStandardClaimNames().contains("iss"));
                assertTrue(TrustMarkStatusClaimsSet.getStandardClaimNames().contains("iat"));
                assertTrue(TrustMarkStatusClaimsSet.getStandardClaimNames().contains("trust_mark"));
                assertTrue(TrustMarkStatusClaimsSet.getStandardClaimNames().contains("status"));
                assertEquals(4, TrustMarkStatusClaimsSet.getStandardClaimNames().size());
        }


        @Test
        void requiredClaimNames() {

                assertTrue(TrustMarkStatusClaimsSet.getRequiredClaimNames().contains("iss"));
                assertTrue(TrustMarkStatusClaimsSet.getRequiredClaimNames().contains("iat"));
                assertTrue(TrustMarkStatusClaimsSet.getRequiredClaimNames().contains("trust_mark"));
                assertTrue(TrustMarkStatusClaimsSet.getRequiredClaimNames().contains("status"));
                assertEquals(4, TrustMarkStatusClaimsSet.getRequiredClaimNames().size());
        }


        @Test
        void constructorsAndRoundtrip()
                throws Exception {

                TrustMarkStatusClaimsSet claimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER_ID.toIssuer(),
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE);

                assertEquals(ISSUER_ID.toIssuer(), claimsSet.getIssuer());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertEquals(TRUST_MARK.getSignedJWT().serialize(),
                             claimsSet.getTrustMark().getSignedJWT().serialize());
                assertEquals(TrustMarkStatus.ACTIVE, claimsSet.getStatus());

                TrustMarkStatusClaimsSet fromEntityID = new TrustMarkStatusClaimsSet(
                        ISSUER_ID,
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.REVOKED);
                assertEquals(ISSUER_ID.toIssuer(), fromEntityID.getIssuer());
                assertEquals(TrustMarkStatus.REVOKED, fromEntityID.getStatus());

                TrustMarkStatusClaimsSet roundtripped = new TrustMarkStatusClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(claimsSet.toJSONObject(), roundtripped.toJSONObject());
        }


        @Test
        void parseExample()
                throws Exception {

                String json =
                        "{" +
                                "  \"iss\": \"https://www.agid.gov.it\"," +
                                "  \"trust_mark\": \"" + TRUST_MARK.getSignedJWT().serialize() + "\"," +
                                "  \"iat\": 1759897995," +
                                "  \"status\": \"active\"" +
                                "}";

                TrustMarkStatusClaimsSet claimsSet = new TrustMarkStatusClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new Issuer("https://www.agid.gov.it"), claimsSet.getIssuer());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1759897995), claimsSet.getIssueTime());
                assertEquals(TRUST_MARK.getSignedJWT().serialize(),
                             claimsSet.getTrustMark().getSignedJWT().serialize());
                assertEquals(TrustMarkStatus.ACTIVE, claimsSet.getStatus());

                assertEquals(JSONObjectUtils.parse(json), claimsSet.toJSONObject());
        }


        @Test
        void parseMissingRequiredClaims()
                throws Exception {

                String json =
                        "{" +
                                "  \"iss\": \"https://www.agid.gov.it\"," +
                                "  \"trust_mark\": \"" + TRUST_MARK.getSignedJWT().serialize() + "\"," +
                                "  \"iat\": 1759897995," +
                                "  \"status\": \"active\"" +
                                "}";

                JSONObject jsonObject = JSONObjectUtils.parse(json);

                new TrustMarkStatusClaimsSet(JWTClaimsSet.parse(json));

                for (String claimName: jsonObject.keySet()) {

                        JSONObject illegalJSONObject = new JSONObject(jsonObject);
                        illegalJSONObject.remove(claimName);

                        try {
                                new TrustMarkStatusClaimsSet(JWTClaimsSet.parse(illegalJSONObject));
                                fail();
                        } catch (ParseException e) {
                                assertEquals("Missing or invalid " + claimName, e.getMessage());
                        }
                }
        }


        @Test
        void parseInvalidTrustMark()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER_ID.toIssuer(),
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE).toJWTClaimsSet();

                JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder(jwtClaimsSet);
                builder.claim(TrustMarkStatusClaimsSet.TRUST_MARK_CLAIM_NAME, "not-a-jwt");

                try {
                        new TrustMarkStatusClaimsSet(builder.build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark", e.getMessage());
                }
        }


        @Test
        void parseInvalidStatus()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = new TrustMarkStatusClaimsSet(
                        ISSUER_ID.toIssuer(),
                        IAT,
                        TRUST_MARK,
                        TrustMarkStatus.ACTIVE).toJWTClaimsSet();

                JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder(jwtClaimsSet);
                builder.claim(TrustMarkStatusClaimsSet.STATUS_CLAIM_NAME, "");

                try {
                        new TrustMarkStatusClaimsSet(builder.build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid status", e.getMessage());
                }
        }
}
