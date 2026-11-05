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

package com.nimbusds.oauth2.sdk.dpop.verifiers;


import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.dpop.DPoPProofFactory;
import com.nimbusds.oauth2.sdk.dpop.DPoPUtils;
import com.nimbusds.oauth2.sdk.dpop.DefaultDPoPProofFactory;
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.DPoPAccessToken;
import com.nimbusds.oauth2.sdk.util.Receiver;
import com.nimbusds.openid.connect.sdk.Nonce;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;


class DPoPProtectedResourceRequestVerifierTest {


        @Test
        void cases()
                throws Exception {

                String htm = "GET";
                URI htu = URI.create("https://c2id.com/userinfo");

                DPoPAccessToken accessToken = new DPoPAccessToken("iat5luciwooSa8Ogh5eweicahG8soo8a");
                Base64URL accessTokenHash = DPoPUtils.computeSHA256(accessToken);

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                ECKey ecJWK = new ECKeyGenerator(Curve.P_256).generate();
                Base64URL jkt = ecJWK.computeThumbprint();
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(jkt);
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        ecJWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2; // seconds
                int maxAge = 10; // seconds

                final AtomicReference<DPoPProofContext> proofCtxRef = new AtomicReference<>();
                Receiver<DPoPProofContext> receiver = new Receiver<DPoPProofContext>() {
                        @Override
                        public void receive(final DPoPProofContext object) {
                                proofCtxRef.set(object);
                        }
                };

                int i = 0;
                for (DPoPProtectedResourceRequestVerifier verifier: Arrays.asList(
                        new DPoPProtectedResourceRequestVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                maxAge,
                                new InMemoryDPoPSingleUseChecker(maxAge, 10)
                        ),
                        new DPoPProtectedResourceRequestVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                new DefaultDPoPSingleUseChecker(maxAge, 10))
                )) {

                        // Track the verifier config
                        i++;

                        // Pass
                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        assertNotNull(proof.getJWTClaimsSet().getStringClaim("ath"));

                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf, (Nonce)null);

                        // Pass, with receiver
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        assertNotNull(proof.getJWTClaimsSet().getStringClaim("ath"));

                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf, Collections.emptySet(), receiver);
                        assertEquals(issuer, proofCtxRef.get().getIssuer());
                        assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                        assertEquals(accessTokenHash, proofCtxRef.get().getAccessTokenHash());
                        proofCtxRef.set(null);

                        // Replay detection
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                if (i == 1) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 10 seconds", e.getMessage());
                                } else if (i == 2) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                                }
                        }

                        // Replay detection, with receiver
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, Collections.emptySet(), receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                if (i == 1) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 10 seconds", e.getMessage());
                                } else if (i == 2) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                                }
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                                assertNull(proofCtxRef.get().getAccessTokenHash());
                                proofCtxRef.set(null);
                        }

                        // Pass with nonce
                        Nonce nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, nonce);
                        assertNotNull(proof.getJWTClaimsSet().getStringClaim("ath"));

                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf, nonce);

                        // Pass with two accepted nonces
                        nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, nonce);
                        assertNotNull(proof.getJWTClaimsSet().getStringClaim("ath"));

                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf, new HashSet<>(Arrays.asList(new Nonce(), nonce)), null);

                        // Pass with three accepted nonces
                        nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, nonce);
                        assertNotNull(proof.getJWTClaimsSet().getStringClaim("ath"));

                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf, new HashSet<>(Arrays.asList(new Nonce(), nonce, new Nonce())), null);

                        // Invalid nonce
                        nonce = new Nonce();
                        Nonce acceptedNonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, nonce);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, acceptedNonce);
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT nonce claim value rejected", e.getMessage());
                        }

                        // Invalid nonce, with receiver
                        nonce = new Nonce();
                        acceptedNonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, nonce);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, Collections.singleton(acceptedNonce), receiver);
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT nonce claim value rejected", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                                assertNull(proofCtxRef.get().getAccessTokenHash());
                                proofCtxRef.set(null);
                        }

                        // Invalid nonce, two are accepted
                        nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, nonce);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, new HashSet<>(Arrays.asList(new Nonce(), new Nonce())), null);
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT nonce claim value rejected", e.getMessage());
                        }

                        // Missing HTTP method
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        try {
                                verifier.verify(null, htu, issuer, proof, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (IllegalArgumentException e) {
                                assertEquals("The HTTP request method must not be null or blank", e.getMessage());
                        }

                        // HTTP method doesn't match
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        try {
                                verifier.verify("POST", htu, issuer, proof, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT htm claim value rejected", e.getMessage());
                        }

                        // Missing HTTP URI
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        try {
                                verifier.verify(htm, null, issuer, proof, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (IllegalArgumentException e) {
                                assertEquals("The HTTP URI must not be null", e.getMessage());
                        }

                        // HTTP URI doesn't match
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        try {
                                verifier.verify(htm, new URI("https://example.com/resource"), issuer, proof, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT htu claim value rejected", e.getMessage());
                        }

                        // Missing DPoP proof
                        try {
                                verifier.verify(htm, htu, issuer, null, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Missing required DPoP proof", e.getMessage());
                        }

                        // Missing access token (required by API)
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        try {
                                verifier.verify(htm, htu, issuer, proof, null, cnf, (Nonce)null);
                                fail();
                        } catch (NullPointerException e) {
                                assertNull(e.getMessage());
                        }

                        // Missing cnf (required by API)
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, null, (Nonce)null);
                                fail();
                        } catch (NullPointerException e) {
                                assertNull(e.getMessage());
                        }

                        // Missing ath
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, (AccessToken)null);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT missing required claims: [ath]", e.getMessage());
                        }

                        // Missing ath, with receiver
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, (AccessToken)null);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, Collections.emptySet(), receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT missing required claims: [ath]", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                                assertNull(proofCtxRef.get().getAccessTokenHash());
                                proofCtxRef.set(null);
                        }

                        // Invalid ath - access token binding
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, new DPoPAccessToken("other-value"));

                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, (Nonce)null);
                                fail();
                        } catch (AccessTokenValidationException e) {
                                assertEquals("The access token hash doesn't match the DPoP proof ath claim", e.getMessage());
                        }

                        // Invalid cnf - access token binding
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);

                        JWKThumbprintConfirmation invalidCNF = new JWKThumbprintConfirmation(new ECKeyGenerator(Curve.P_256).generate().computeThumbprint());

                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, invalidCNF, (Nonce)null);
                                fail();
                        } catch (AccessTokenValidationException e) {
                                assertEquals("The DPoP proof JWK doesn't match the JWK SHA-256 thumbprint confirmation", e.getMessage());
                        }
                }
        }


        @Test
        void casesDeprecatedVerifyMethod()
                throws Exception {

                String htm = "GET";
                URI htu = URI.create("https://c2id.com/userinfo");

                DPoPAccessToken accessToken = new DPoPAccessToken("iat5luciwooSa8Ogh5eweicahG8soo8a");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                ECKey ecJWK = new ECKeyGenerator(Curve.P_256).generate();
                Base64URL jkt = ecJWK.computeThumbprint();
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(jkt);
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        ecJWK,
                        JWSAlgorithm.ES256
                );

                DPoPProtectedResourceRequestVerifier verifier = new DPoPProtectedResourceRequestVerifier(
                        Collections.singleton(JWSAlgorithm.ES256),
                        2,
                        new DefaultDPoPSingleUseChecker(
                                10,
                                10
                        )
                );

                // Pass
                SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                assertNotNull(proof.getJWTClaimsSet().getStringClaim("ath"));

                verifier.verify(htm, htu, issuer, proof, accessToken, cnf);

                // Replay detection
                try {
                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                }

                // Missing HTTP method
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                try {
                        verifier.verify(null, htu, issuer, proof, accessToken, cnf);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The HTTP request method must not be null or blank", e.getMessage());
                }

                // HTTP method doesn't match
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                try {
                        verifier.verify("POST", htu, issuer, proof, accessToken, cnf);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWT htm claim value rejected", e.getMessage());
                }

                // Missing HTTP URI
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                try {
                        verifier.verify(htm, null, issuer, proof, accessToken, cnf);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The HTTP URI must not be null", e.getMessage());
                }

                // HTTP URI doesn't match
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                try {
                        verifier.verify(htm, new URI("https://example.com/resource"), issuer, proof, accessToken, cnf);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWT htu claim value rejected", e.getMessage());
                }

                // Missing DPoP proof
                try {
                        verifier.verify(htm, htu, issuer, null, accessToken, cnf);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Missing required DPoP proof", e.getMessage());
                }

                // Missing access token (required by API)
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                try {
                        verifier.verify(htm, htu, issuer, proof, null, cnf);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }

                // Missing cnf (required by API)
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                try {
                        verifier.verify(htm, htu, issuer, proof, accessToken, null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }

                // Missing ath
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, (AccessToken)null);
                try {
                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWT missing required claims: [ath]", e.getMessage());
                }

                // Invalid ath - access token binding
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, new DPoPAccessToken("other-value"));

                try {
                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf);
                        fail();
                } catch (AccessTokenValidationException e) {
                        assertEquals("The access token hash doesn't match the DPoP proof ath claim", e.getMessage());
                }

                // Invalid cnf - access token binding
                proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);

                JWKThumbprintConfirmation invalidCNF = new JWKThumbprintConfirmation(new ECKeyGenerator(Curve.P_256).generate().computeThumbprint());

                try {
                        verifier.verify(htm, htu, issuer, proof, accessToken, invalidCNF);
                        fail();
                } catch (AccessTokenValidationException e) {
                        assertEquals("The DPoP proof JWK doesn't match the JWK SHA-256 thumbprint confirmation", e.getMessage());
                }
        }


        @Test
        void verify_percentEncodedReservedCharacterInPath()
                throws Exception {

                String htm = "GET";
                URI htu = URI.create("https://api.example.com/user/a%3Db");

                DPoPAccessToken accessToken = new DPoPAccessToken("access-token-value");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                ECKey ecJWK = new ECKeyGenerator(Curve.P_256).generate();
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(ecJWK.computeThumbprint());
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        ecJWK,
                        JWSAlgorithm.ES256
                );

                DPoPProtectedResourceRequestVerifier verifier = new DPoPProtectedResourceRequestVerifier(
                        Collections.singleton(JWSAlgorithm.ES256),
                        2,
                        10,
                        null
                );

                SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);

                assertEquals("https://api.example.com/user/a%3Db", proof.getJWTClaimsSet().getStringClaim("htu"));

                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, (Nonce)null);
        }


        @Test
        void verify_percentEncodedReservedCharacterInPath_mustNotMatchDecodedPath()
                throws Exception {

                String htm = "GET";
                URI encodedHTU = URI.create("https://api.example.com/user/a%3Db");
                URI decodedHTU = URI.create("https://api.example.com/user/a=b");

                DPoPAccessToken accessToken = new DPoPAccessToken("access-token-value");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                ECKey ecJWK = new ECKeyGenerator(Curve.P_256).generate();
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(ecJWK.computeThumbprint());
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        ecJWK,
                        JWSAlgorithm.ES256
                );

                DPoPProtectedResourceRequestVerifier verifier = new DPoPProtectedResourceRequestVerifier(
                        Collections.singleton(JWSAlgorithm.ES256),
                        2,
                        10,
                        null
                );

                SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, encodedHTU, accessToken);

                try {
                        verifier.verify(htm, decodedHTU, issuer, proof, accessToken, cnf, (Nonce)null);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWT htu claim value rejected", e.getMessage());
                }
        }
}
