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
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.dpop.DPoPProofFactory;
import com.nimbusds.oauth2.sdk.dpop.DefaultDPoPProofFactory;
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation;
import com.nimbusds.oauth2.sdk.id.JWTID;
import com.nimbusds.oauth2.sdk.util.Receiver;
import com.nimbusds.openid.connect.sdk.Nonce;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;


class DPoPTokenRequestVerifierTest {


        @Test
        void forTokenEndpointRS256()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                RSAKey rsaJWK = new RSAKeyGenerator(2048).generate();
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(rsaJWK.computeThumbprint());
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        rsaJWK,
                        JWSAlgorithm.RS256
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
                for (DPoPTokenRequestVerifier verifier: Arrays.asList(
                        new DPoPTokenRequestVerifier(
                                Collections.singleton(JWSAlgorithm.RS256),
                                htu,
                                maxClockSkew,
                                maxAge,
                                new InMemoryDPoPSingleUseChecker(maxAge, 10)
                        ),
                        new DPoPTokenRequestVerifier(
                                Collections.singleton(JWSAlgorithm.RS256),
                                htu,
                                maxClockSkew,
                                new DefaultDPoPSingleUseChecker(maxAge, 10))
                )) {

                        // Track the verifier config
                        i++;

                        // Pass
                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        assertEquals(cnf, verifier.verify(issuer, proof, (Nonce)null));

                        // Pass, with receiver
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        assertEquals(cnf, verifier.verify(issuer, proof, Collections.emptySet(), receiver));
                        assertEquals(issuer, proofCtxRef.get().getIssuer());
                        assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                        assertNull(proofCtxRef.get().getAccessTokenHash());
                        proofCtxRef.set(null);

                        // Replay detection
                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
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
                                verifier.verify(issuer, proof, Collections.emptySet(), receiver);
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

                        // Nonce
                        Nonce nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, nonce);
                        assertEquals(cnf, verifier.verify(issuer, proof, nonce));

                        // Nonce, with receiver
                        nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, nonce);
                        assertEquals(cnf, verifier.verify(issuer, proof, Collections.singleton(nonce), receiver));
                        assertEquals(issuer, proofCtxRef.get().getIssuer());
                        assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                        assertNull(proofCtxRef.get().getAccessTokenHash());
                        proofCtxRef.set(null);

                        // Invalid nonce
                        nonce = new Nonce();
                        Nonce acceptedNonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, nonce);

                        try {
                                verifier.verify(issuer, proof, acceptedNonce);
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT nonce claim value rejected", e.getMessage());
                        }

                        try {
                                verifier.verify(issuer, proof, new HashSet<>(Arrays.asList(new Nonce(), acceptedNonce)));
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT nonce claim value rejected", e.getMessage());
                        }

                        // Missing nonce
                        acceptedNonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        try {
                                verifier.verify(issuer, proof, acceptedNonce);
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT missing required claims: [nonce]", e.getMessage());
                        }

                        try {
                                verifier.verify(issuer, proof, new HashSet<>(Arrays.asList(new Nonce(), acceptedNonce)));
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT missing required claims: [nonce]", e.getMessage());
                        }

                        // Invalid HTTP URL
                        proof = dPoPProofFactory.createDPoPJWT(htm, URI.create("https://op.example.com/userinfo"));

                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT htu claim value rejected", e.getMessage());
                        }

                        // Invalid HTTP method
                        proof = dPoPProofFactory.createDPoPJWT("GET", htu);

                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT htm claim value rejected", e.getMessage());
                        }

                        // JWS alg not accepted
                        proof = new DefaultDPoPProofFactory(
                                new ECKeyGenerator(Curve.P_256).generate(),
                                JWSAlgorithm.ES256
                        ).createDPoPJWT(htm, htu);

                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWS header algorithm not accepted: ES256", e.getMessage());
                        }

                        // JWS alg not accepted, with receiver
                        proof = new DefaultDPoPProofFactory(
                                new ECKeyGenerator(Curve.P_256).generate(),
                                JWSAlgorithm.ES256
                        ).createDPoPJWT(htm, htu);

                        try {
                                verifier.verify(issuer, proof, Collections.emptySet(), receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWS header algorithm not accepted: ES256", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertNull(proofCtxRef.get().getJWTClaimsSet());
                                assertNull(proofCtxRef.get().getAccessTokenHash());
                                proofCtxRef.set(null);
                        }

                        // Missing typ header
                        JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                                .jwtID(new JWTID().getValue())
                                .claim("htm", htm)
                                .claim("htu", htu.toString())
                                .issueTime(new Date())
                                .build();
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256).jwk(rsaJWK.toPublicJWK()).build(),
                                jwtClaimsSet
                        );
                        proof.sign(new RSASSASigner(rsaJWK));

                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Required JOSE header typ (type) parameter is missing", e.getMessage());
                        }

                        // Missing jwk header
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256).type(DPoPProofFactory.TYPE).build(),
                                jwtClaimsSet
                        );
                        proof.sign(new RSASSASigner(rsaJWK));

                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Missing JWS jwk header parameter", e.getMessage());
                        }

                        // Missing jwk header, with receiver
                        try {
                                verifier.verify(issuer, proof, Collections.emptySet(), receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Missing JWS jwk header parameter", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertNull(proofCtxRef.get().getJWTClaimsSet());
                                assertNull(proofCtxRef.get().getAccessTokenHash());
                                proofCtxRef.set(null);
                        }

                        // Signing key doesn't match jwk header
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256)
                                        .type(DPoPProofFactory.TYPE)
                                        .jwk(new RSAKeyGenerator(2048).generate().toPublicJWK())
                                        .build(),
                                jwtClaimsSet
                        );
                        proof.sign(new RSASSASigner(rsaJWK));

                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Signed JWT rejected: Invalid signature", e.getMessage());
                        }

                        // Signing key doesn't match jwk header, with receiver
                        try {
                                verifier.verify(issuer, proof, Collections.emptySet(), receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Signed JWT rejected: Invalid signature", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertNull(proofCtxRef.get().getJWTClaimsSet());
                                assertNull(proofCtxRef.get().getAccessTokenHash());
                                proofCtxRef.set(null);
                        }

                        // jwk in header other key type
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256)
                                        .type(DPoPProofFactory.TYPE)
                                        .jwk(new ECKeyGenerator(Curve.P_256).generate().toPublicJWK())
                                        .build(),
                                jwtClaimsSet
                        );
                        proof.sign(new RSASSASigner(rsaJWK));

                        try {
                                verifier.verify(issuer, proof, (Nonce)null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWS header alg / jwk mismatch: alg=RS256 jwk.kty=EC", e.getMessage());
                        }
                }
        }


        @Test
        void forTokenEndpointRS256DeprecatedVerifyMethod()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                RSAKey rsaJWK = new RSAKeyGenerator(2048).generate();
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(rsaJWK.computeThumbprint());
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        rsaJWK,
                        JWSAlgorithm.RS256
                );

                DPoPTokenRequestVerifier verifier = new DPoPTokenRequestVerifier(
                        Collections.singleton(JWSAlgorithm.RS256),
                        htu,
                        2,
                        new DefaultDPoPSingleUseChecker(
                                10,
                                10
                        )
                );

                SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                assertEquals(cnf, verifier.verify(issuer, proof));

                // Replay detection
                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                }

                // Invalid HTTP URL
                proof = dPoPProofFactory.createDPoPJWT(htm, URI.create("https://op.example.com/userinfo"));

                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWT htu claim value rejected", e.getMessage());
                }

                // Invalid HTTP method
                proof = dPoPProofFactory.createDPoPJWT("GET", htu);

                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWT htm claim value rejected", e.getMessage());
                }

                // JWS alg not accepted
                proof = new DefaultDPoPProofFactory(
                        new ECKeyGenerator(Curve.P_256).generate(),
                        JWSAlgorithm.ES256
                ).createDPoPJWT(htm, htu);

                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWS header algorithm not accepted: ES256", e.getMessage());
                }

                // Missing typ header
                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .jwtID(new JWTID().getValue())
                        .claim("htm", htm)
                        .claim("htu", htu.toString())
                        .issueTime(new Date())
                        .build();
                proof = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256).jwk(rsaJWK.toPublicJWK()).build(),
                        jwtClaimsSet
                );
                proof.sign(new RSASSASigner(rsaJWK));

                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: Required JOSE header typ (type) parameter is missing", e.getMessage());
                }

                // Missing jwk header
                proof = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256).type(DPoPProofFactory.TYPE).build(),
                        jwtClaimsSet
                );
                proof.sign(new RSASSASigner(rsaJWK));

                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: Missing JWS jwk header parameter", e.getMessage());
                }

                // Signing key doesn't match jwk header
                proof = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(DPoPProofFactory.TYPE)
                                .jwk(new RSAKeyGenerator(2048).generate().toPublicJWK())
                                .build(),
                        jwtClaimsSet
                );
                proof.sign(new RSASSASigner(rsaJWK));

                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: Signed JWT rejected: Invalid signature", e.getMessage());
                }

                // jwk in header other key type
                proof = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(DPoPProofFactory.TYPE)
                                .jwk(new ECKeyGenerator(Curve.P_256).generate().toPublicJWK())
                                .build(),
                        jwtClaimsSet
                );
                proof.sign(new RSASSASigner(rsaJWK));

                try {
                        verifier.verify(issuer, proof);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: JWS header alg / jwk mismatch: alg=RS256 jwk.kty=EC", e.getMessage());
                }
        }


        @Test
        void constructorNullEndpoint() {

                NullPointerException exception = null;
                try {
                        new DPoPTokenRequestVerifier(
                                Collections.singleton(JWSAlgorithm.RS256),
                                null,
                                2,
                                10,
                                new InMemoryDPoPSingleUseChecker(
                                        10,
                                        10
                                )
                        );
                } catch (NullPointerException e) {
                        exception = e;
                }

                assertNull(exception.getMessage());
        }


        @Test
        void deprecatedConstructorNullEndpoint() {

                NullPointerException exception = null;
                try {
                        new DPoPTokenRequestVerifier(
                                Collections.singleton(JWSAlgorithm.RS256),
                                null,
                                2,
                                new DefaultDPoPSingleUseChecker(
                                        10,
                                        10
                                )
                        );
                } catch (NullPointerException e) {
                        exception = e;
                }

                assertNull(exception.getMessage());
        }
}
