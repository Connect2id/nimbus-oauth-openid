/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2021, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.claims;


import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;


class HashClaimTest {


        @Test
        void getMessageDigestInstanceSHA256() {

                for (JWSAlgorithm jwsAlgorithm: Arrays.asList(
                        JWSAlgorithm.HS256,
                        JWSAlgorithm.RS256,
                        JWSAlgorithm.PS256,
                        JWSAlgorithm.ES256,
                        JWSAlgorithm.ES256K)) {

                        MessageDigest md = HashClaim.getMessageDigestInstance(jwsAlgorithm);

                        assertEquals("SHA-256", md.getAlgorithm());
                }
        }


        @Test
        void getMessageDigestInstanceSHA384() {

                for (JWSAlgorithm jwsAlgorithm: Arrays.asList(
                        JWSAlgorithm.HS384,
                        JWSAlgorithm.RS384,
                        JWSAlgorithm.PS384,
                        JWSAlgorithm.ES384)) {

                        MessageDigest md = HashClaim.getMessageDigestInstance(jwsAlgorithm);

                        assertEquals("SHA-384", md.getAlgorithm());
                }
        }


        @Test
        void getMessageDigestInstanceSHA512() {

                for (JWSAlgorithm jwsAlgorithm: Arrays.asList(
                        JWSAlgorithm.HS512,
                        JWSAlgorithm.RS512,
                        JWSAlgorithm.PS512,
                        JWSAlgorithm.ES512)) {

                        MessageDigest md = HashClaim.getMessageDigestInstance(jwsAlgorithm);

                        assertEquals("SHA-512", md.getAlgorithm());
                }
        }


        @Test
        void getMessageDigestInstanceSHA512EdDSA() {

                MessageDigest md = HashClaim.getMessageDigestInstance(JWSAlgorithm.EdDSA, Curve.Ed25519);
                assertEquals("SHA-512", md.getAlgorithm());
        }
}
