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
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkDelegationTest {


        private static final Issuer ISS = new Issuer("https://registry.example.com/companies");


        private static final Subject SUB = new Subject("https://tm-issuer.example.com");


        private static final TrustMarkType TRUST_MARK_TYPE = new TrustMarkType("https://tm-issuer.example.com/registered-company");


        private static final Date NOW = DateUtils.nowWithSecondsPrecision();


        private static final Date IAT = NOW;


        private static final Date EXP = new Date(NOW.getTime() + 3_600_1000);


        private static final URI REF = URI.create("https://tm-issuer.example.com/registered-company.pdf");


        private static final RSAKey RSA_JWK;


        private static final JWKSet JWK_SET;


        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyIDFromThumbprint(true)
                                .generate();
                        JWK_SET = new JWKSet(RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void constants() {

                assertEquals(TrustMarkDelegation.JOSE_OBJECT_TYPE, new JOSEObjectType("trust-mark-delegation+jwt"));
                assertEquals("application/trust-mark-delegation+jwt", TrustMarkDelegation.CONTENT_TYPE.toString());
        }


        @Test
        void lifeCycle()
                throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);
                claimsSet.setReference(REF);

                TrustMarkDelegation delegation = TrustMarkDelegation.sign(
                        claimsSet,
                        RSA_JWK);

                SignedJWT jwt = delegation.getSignedJWT();

                assertEquals(JWSAlgorithm.RS256, jwt.getHeader().getAlgorithm());
                assertEquals(TrustMarkDelegation.JOSE_OBJECT_TYPE, jwt.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), jwt.getHeader().getKeyID());
                assertEquals(3, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJWTClaimsSet(), jwt.getJWTClaimsSet());

                delegation = TrustMarkDelegation.parse(jwt.serialize());
                assertEquals(claimsSet.toJWTClaimsSet(), delegation.getClaimsSet().toJWTClaimsSet());
                assertEquals(jwt.serialize(), delegation.getSignedJWT().serialize());

                delegation.verifySignature(JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        @Test
        void lifeCyclePS256()
                throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);
                claimsSet.setReference(REF);

                TrustMarkDelegation delegation = TrustMarkDelegation.sign(
                        claimsSet,
                        RSA_JWK,
                        JWSAlgorithm.PS256);

                SignedJWT jwt = delegation.getSignedJWT();

                assertEquals(JWSAlgorithm.PS256, jwt.getHeader().getAlgorithm());
                assertEquals(TrustMarkDelegation.JOSE_OBJECT_TYPE, jwt.getHeader().getType());
                assertEquals(RSA_JWK.getKeyID(), jwt.getHeader().getKeyID());
                assertEquals(3, jwt.getHeader().toJSONObject().size());

                assertEquals(claimsSet.toJWTClaimsSet(), jwt.getJWTClaimsSet());

                delegation = TrustMarkDelegation.parse(jwt.serialize());
                assertEquals(claimsSet.toJWTClaimsSet(), delegation.getClaimsSet().toJWTClaimsSet());
                assertEquals(jwt.serialize(), delegation.getSignedJWT().serialize());

                delegation.verifySignature(JWK_SET, Collections.singletonList(JWSAlgorithm.PS256));
        }


        @Test
        void parseIllegalJWT() {

                try {
                        TrustMarkDelegation.parse("abc");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark delegation: Invalid serialized unsecured/JWS/JWE object: Missing part delimiters", e.getMessage());
                }
        }


        @Test
        void parseWrongJOSEType()
                throws Exception {

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);
                TrustMark trustMark = TrustMark.sign(claimsSet, RSA_JWK);

                try {
                        TrustMarkDelegation.parse(trustMark.getSignedJWT());
                        fail();
                } catch (ParseException e) {
                        assertTrue(e.getMessage().startsWith("Invalid trust mark delegation:"));
                }
        }


        @Test
        void verifyInvalidSignature()
                throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);

                TrustMarkDelegation delegation = TrustMarkDelegation.sign(
                        claimsSet,
                        new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyIDFromThumbprint(true)
                                .generate(),
                        JWSAlgorithm.RS256);

                SignedJWT jwt = delegation.getSignedJWT();

                delegation = TrustMarkDelegation.parse(jwt.serialize());

                try {
                        delegation.verifySignature(JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }
}
