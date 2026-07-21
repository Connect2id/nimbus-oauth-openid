/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.TypelessAccessToken;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;


class AccessTokenHashTest {


        @Test
        void computeAgainstSpecExample() {

                AccessToken token = new TypelessAccessToken("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y");

                assertEquals(new AccessTokenHash("77QmUPtjPfzWtF2AnpK9RQ"), AccessTokenHash.compute(token, JWSAlgorithm.RS256));
                assertEquals(new AccessTokenHash("77QmUPtjPfzWtF2AnpK9RQ"), AccessTokenHash.compute(token, JWSAlgorithm.RS256, null));
        }


        // https://bitbucket.org/openid/connect/issues/1125/_hash-algorithm-for-eddsa-id-tokens#comment-57040192
        @Test
        void computeWithSHA256() {

                AccessToken token = new TypelessAccessToken("YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL");

                AccessTokenHash expectedHash = new AccessTokenHash("xsZZrUssMXjL3FBlzoSh2g");

                for (JWSAlgorithm jwsAlgorithm: Arrays.asList(
                        JWSAlgorithm.HS256,
                        JWSAlgorithm.RS256,
                        JWSAlgorithm.PS256,
                        JWSAlgorithm.ES256,
                        JWSAlgorithm.ES256K)) {

                        assertEquals(expectedHash, AccessTokenHash.compute(token, jwsAlgorithm));
                        assertEquals(expectedHash, AccessTokenHash.compute(token, jwsAlgorithm, null));
                }
        }


        // https://bitbucket.org/openid/connect/issues/1125/_hash-algorithm-for-eddsa-id-tokens#comment-57040192
        @Test
        void computeWithSHA384() {

                AccessToken token = new TypelessAccessToken("YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL");

                AccessTokenHash expectedHash = new AccessTokenHash("adt46pcdiB-l6eTNifgoVM-5AIJAxq84");

                for (JWSAlgorithm jwsAlgorithm: Arrays.asList(
                        JWSAlgorithm.HS384,
                        JWSAlgorithm.RS384,
                        JWSAlgorithm.PS384,
                        JWSAlgorithm.ES384)) {

                        assertEquals(expectedHash, AccessTokenHash.compute(token, jwsAlgorithm));
                        assertEquals(expectedHash, AccessTokenHash.compute(token, jwsAlgorithm, null));
                }
        }


        // https://bitbucket.org/openid/connect/issues/1125/_hash-algorithm-for-eddsa-id-tokens#comment-57040192
        @Test
        void computeWithSHA512() {

                AccessToken token = new TypelessAccessToken("YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL");

                AccessTokenHash expectedHash = new AccessTokenHash("p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY");

                for (JWSAlgorithm jwsAlgorithm: Arrays.asList(
                        JWSAlgorithm.HS512,
                        JWSAlgorithm.RS512,
                        JWSAlgorithm.PS512,
                        JWSAlgorithm.ES512)) {

                        assertEquals(expectedHash, AccessTokenHash.compute(token, jwsAlgorithm));
                        assertEquals(expectedHash, AccessTokenHash.compute(token, jwsAlgorithm, null));
                }
        }


        // https://bitbucket.org/openid/connect/issues/1125/_hash-algorithm-for-eddsa-id-tokens#comment-57040192
        @Test
        void computeWithSHA512EdDSA() {

                AccessToken token = new TypelessAccessToken("YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL");

                AccessTokenHash expectedHash = new AccessTokenHash("p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY");

                assertEquals(expectedHash, AccessTokenHash.compute(token, JWSAlgorithm.EdDSA, Curve.Ed25519));
        }


        @Test
        void equality() {

                AccessToken token = new TypelessAccessToken("12345678");

                AccessTokenHash hash1 = AccessTokenHash.compute(token, JWSAlgorithm.HS512, null);

                AccessTokenHash hash2 = AccessTokenHash.compute(token, JWSAlgorithm.HS512, null);

                assertNotNull(hash1);

                assertNotNull(hash2);

                assertEquals(hash1, hash2);
        }


        @Test
        void unsupportedJWSAlg() {

                AccessToken token = new TypelessAccessToken("12345678");

                assertNull(AccessTokenHash.compute(token, new JWSAlgorithm("no-such-alg")));
                assertNull(AccessTokenHash.compute(token, new JWSAlgorithm("no-such-alg"), null));
        }


        @Test
        void iDTokenRequirement()
                throws Exception {

                // code flow
                // http://openid.net/specs/openid-connect-core-1_0.html#CodeIDToken
                assertFalse(AccessTokenHash.isRequiredInIDTokenClaims(ResponseType.parse("code")));

                // implicit flow
                // http://openid.net/specs/openid-connect-core-1_0.html#ImplicitIDToken
                assertFalse(AccessTokenHash.isRequiredInIDTokenClaims(ResponseType.parse("id_token")));
                assertTrue(AccessTokenHash.isRequiredInIDTokenClaims(ResponseType.parse("id_token token")));

                // hybrid flow
                // http://openid.net/specs/openid-connect-core-1_0.html#HybridIDToken
                assertFalse(AccessTokenHash.isRequiredInIDTokenClaims(ResponseType.parse("code id_token")));
                assertFalse(AccessTokenHash.isRequiredInIDTokenClaims(ResponseType.parse("code token")));
                assertTrue(AccessTokenHash.isRequiredInIDTokenClaims(ResponseType.parse("code id_token token")));
        }
}
