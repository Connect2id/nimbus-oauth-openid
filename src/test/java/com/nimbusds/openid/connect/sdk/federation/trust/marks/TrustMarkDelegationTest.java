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

package com.nimbusds.openid.connect.sdk.federation.trust.marks;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import junit.framework.TestCase;

import java.net.URI;
import java.util.Date;


public class TrustMarkDelegationTest extends TestCase {

        private static final Issuer ISS = new Issuer("https://registry.example.com/companies");
        private static final Subject SUB = new Subject("https://tm-issuer.example.com");
        private static final Identifier ID = new Identifier("https://tm-issuer.example.com/registered-company");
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


        public void testConstants() {

                assertEquals(new JOSEObjectType("trust-mark-delegation+jwt"), TrustMarkDelegation.JOSE_OBJECT_TYPE);
                assertEquals("application/trust-mark-delegation+jwt", TrustMarkDelegation.CONTENT_TYPE.toString());
        }


        public void testLifeCycle() throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);
                claimsSet.setExpirationTime(EXP);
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

                delegation.verifySignature(JWK_SET);
        }


        public void testLifeCycle_PS256() throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);
                claimsSet.setExpirationTime(EXP);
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

                delegation.verifySignature(JWK_SET);
        }


        public void testParse_illegalJWT() {

                try {
                        TrustMarkDelegation.parse("abc");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid trust mark delegation: Invalid serialized unsecured/JWS/JWE object: Missing part delimiters",  e.getMessage());
                }
        }


        public void testVerify_expired() throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);
                claimsSet.setExpirationTime(new Date(NOW.getTime() - 61_000));

                TrustMarkDelegation delegation = TrustMarkDelegation.sign(
                        claimsSet,
                        RSA_JWK,
                        JWSAlgorithm.PS256);

                SignedJWT jwt = delegation.getSignedJWT();

                delegation = TrustMarkDelegation.parse(jwt.serialize());

                try {
                        delegation.verifySignature(JWK_SET);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Expired JWT", e.getMessage());
                }
        }


        public void testVerify_invalidSignature() throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);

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
                        delegation.verifySignature(JWK_SET);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }
}
