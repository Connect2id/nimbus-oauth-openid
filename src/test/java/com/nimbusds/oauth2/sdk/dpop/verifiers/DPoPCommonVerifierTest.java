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


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.dpop.DPoPProofFactory;
import com.nimbusds.oauth2.sdk.dpop.DefaultDPoPProofFactory;
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation;
import com.nimbusds.oauth2.sdk.id.JWTID;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.DPoPAccessToken;
import com.nimbusds.oauth2.sdk.util.Receiver;
import com.nimbusds.openid.connect.sdk.Nonce;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;


class DPoPCommonVerifierTest {


        private static final ECKey EC_JWK;


        static {
                try {
                        EC_JWK = new ECKeyGenerator(Curve.P_256)
                                .keyID("1")
                                .generate();
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void supportedJWSAlgorithms() {

                Set<JWSAlgorithm> jwsAlgorithms = new HashSet<>();
                jwsAlgorithms.addAll(JWSAlgorithm.Family.RSA);
                jwsAlgorithms.addAll(JWSAlgorithm.Family.EC);

                assertEquals(DPoPCommonVerifier.SUPPORTED_JWS_ALGORITHMS, jwsAlgorithms);

                int maxClockSkew = 2;
                int maxAge = 10;

                new DPoPCommonVerifier(
                        jwsAlgorithms,
                        maxClockSkew,
                        maxAge,
                        new InMemoryDPoPSingleUseChecker(
                                maxAge,
                                10
                        )
                );

                new DPoPCommonVerifier(
                        jwsAlgorithms,
                        2,
                        new DefaultDPoPSingleUseChecker(
                                10,
                                10
                        )
                );
        }


        @Test
        void forTokenEndpointES256()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2; // seconds
                int maxAge = 10; // seconds

                int i = 0;
                for (DPoPCommonVerifier verifier: Arrays.asList(
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                maxAge,
                                new InMemoryDPoPSingleUseChecker(maxAge, 10)
                        ),
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                new DefaultDPoPSingleUseChecker(maxAge, 10))
                )) {

                        // Track the verifier config
                        i++;

                        // Basic
                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        verifier.verify(htm, htu, issuer, proof, null, null, null, null);

                        // Basic, with receiver
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        final AtomicReference<DPoPProofContext> proofCtxRef = new AtomicReference<>();
                        Receiver<DPoPProofContext> receiver = new Receiver<DPoPProofContext>() {
                                @Override
                                public void receive(final DPoPProofContext object) {
                                        proofCtxRef.set(object);
                                }
                        };
                        verifier.verify(htm, htu, issuer, proof, null, null, null, receiver);
                        assertEquals(issuer, proofCtxRef.get().getIssuer());
                        assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                        proofCtxRef.set(null);

                        // Replay detection
                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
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
                                verifier.verify(htm, htu, issuer, proof, null, null, null, receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                if (i == 1) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 10 seconds", e.getMessage());
                                } else if (i == 2) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                                }
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                                proofCtxRef.set(null);
                        }

                        // Nonce
                        Nonce nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, nonce);

                        verifier.verify(htm, htu, issuer, proof, null, null, Collections.singleton(nonce), null);

                        // Replay detection with nonce
                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, Collections.singleton(nonce), null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                if (i == 1) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 10 seconds", e.getMessage());
                                } else if (i == 2) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                                }
                        }

                        // Invalid nonce
                        Nonce proofNonce = new Nonce();
                        Nonce acceptedNonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, proofNonce);
                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, Collections.singleton(acceptedNonce), null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT nonce claim value rejected", e.getMessage());
                        }


                        // Invalid HTTP method
                        proof = dPoPProofFactory.createDPoPJWT("PUT", htu);

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT htm claim value rejected", e.getMessage());
                        }


                        // Invalid HTTP method, with receiver
                        proof = dPoPProofFactory.createDPoPJWT("PUT", htu);

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT htm claim value rejected", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertEquals(proof.getJWTClaimsSet(), proofCtxRef.get().getJWTClaimsSet());
                                proofCtxRef.set(null);
                        }

                        // Invalid HTTP URL
                        proof = dPoPProofFactory.createDPoPJWT(htm, URI.create("https://op.example.com/userinfo"));

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT htu claim value rejected", e.getMessage());
                        }

                        // JWS alg not accepted
                        proof = new DefaultDPoPProofFactory(
                                new RSAKeyGenerator(2048).generate(),
                                JWSAlgorithm.RS256
                        ).createDPoPJWT(htm, htu);

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWS header algorithm not accepted: RS256", e.getMessage());
                        }

                        // JWS alg not accepted, with receiver
                        proof = new DefaultDPoPProofFactory(
                                new RSAKeyGenerator(2048).generate(),
                                JWSAlgorithm.RS256
                        ).createDPoPJWT(htm, htu);

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWS header algorithm not accepted: RS256", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertNull(proofCtxRef.get().getJWTClaimsSet());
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
                                new JWSHeader.Builder(JWSAlgorithm.ES256).jwk(EC_JWK.toPublicJWK()).build(),
                                jwtClaimsSet
                        );
                        proof.sign(new ECDSASigner(EC_JWK));

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Required JOSE header typ (type) parameter is missing", e.getMessage());
                        }

                        // Missing jwk header
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.ES256).type(DPoPProofFactory.TYPE).build(),
                                jwtClaimsSet
                        );
                        proof.sign(new ECDSASigner(EC_JWK));

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Missing JWS jwk header parameter", e.getMessage());
                        }

                        // Signing key doesn't match jwk header
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.ES256)
                                        .type(DPoPProofFactory.TYPE)
                                        .jwk(new ECKeyGenerator(Curve.P_256).generate().toPublicJWK())
                                        .build(),
                                jwtClaimsSet
                        );
                        proof.sign(new ECDSASigner(EC_JWK));

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Signed JWT rejected: Invalid signature", e.getMessage());
                        }

                        // Signing key doesn't match jwk header, with receiver
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.ES256)
                                        .type(DPoPProofFactory.TYPE)
                                        .jwk(new ECKeyGenerator(Curve.P_256).generate().toPublicJWK())
                                        .build(),
                                jwtClaimsSet
                        );
                        proof.sign(new ECDSASigner(EC_JWK));

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, receiver);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: Signed JWT rejected: Invalid signature", e.getMessage());
                                assertEquals(issuer, proofCtxRef.get().getIssuer());
                                assertNull(proofCtxRef.get().getJWTClaimsSet());
                                proofCtxRef.set(null);
                        }

                        // jwk in header other key type
                        proof = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.ES256)
                                        .type(DPoPProofFactory.TYPE)
                                        .jwk(new RSAKeyGenerator(2048).generate().toPublicJWK())
                                        .build(),
                                jwtClaimsSet
                        );
                        proof.sign(new ECDSASigner(EC_JWK));

                        try {
                                verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWS header alg / jwk mismatch: alg=ES256 jwk.kty=RSA", e.getMessage());
                        }
                }
        }


        @Test
        void forProtectedResource()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/userinfo");

                DPoPAccessToken accessToken = new DPoPAccessToken("iat5luciwooSa8Ogh5eweicahG8soo8a");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                ECKey EC_JWK = new ECKeyGenerator(Curve.P_256).generate();
                Base64URL jkt = EC_JWK.computeThumbprint();
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(jkt);
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2; // seconds
                int maxAge = 10; // seconds

                int i = 0;

                for (DPoPCommonVerifier verifier: Arrays.asList(
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                maxAge,
                                new InMemoryDPoPSingleUseChecker(maxAge, 10)
                        ),
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                new DefaultDPoPSingleUseChecker(maxAge, 10))
                )) {

                        // Track the verifier config
                        i++;

                        // Basic
                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        assertNotNull(proof.getJWTClaimsSet().getStringClaim("ath"));

                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf, null, null);

                        // Replay detection
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                if (i == 1) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 10 seconds", e.getMessage());
                                } else if (i == 2) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                                }
                        }

                        // Nonce
                        Nonce nonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, nonce);

                        verifier.verify(htm, htu, issuer, proof, accessToken, cnf, Collections.singleton(nonce), null);

                        // Replay detection with nonce
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, Collections.singleton(nonce), null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                if (i == 1) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 10 seconds", e.getMessage());
                                } else if (i == 2) {
                                        assertEquals("Invalid DPoP proof: The jti was already used in the past 0 seconds", e.getMessage());
                                }
                        }

                        // Invalid nonce
                        Nonce proofNonce = new Nonce();
                        Nonce acceptedNonce = new Nonce();
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken, proofNonce);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, null, Collections.singleton(acceptedNonce), null);
                                fail();
                        } catch (InvalidDPoPNonceException e) {
                                assertEquals("Invalid DPoP proof: JWT nonce claim value rejected", e.getMessage());
                        }

                        // Missing cnf
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);
                        NullPointerException npe = null;
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, null, null, null);
                                fail();
                        } catch (NullPointerException e) {
                                npe = e;
                        }

                        assertNotNull(npe);

                        // Missing ath
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, (AccessToken)null);
                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, null, null);
                                fail();
                        } catch (InvalidDPoPProofException e) {
                                assertEquals("Invalid DPoP proof: JWT missing required claims: [ath]", e.getMessage());
                        }

                        // Invalid ath - access token binding
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, new DPoPAccessToken("other-value"));

                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, cnf, null, null);
                                fail();
                        } catch (AccessTokenValidationException e) {
                                assertEquals("The access token hash doesn't match the DPoP proof ath claim", e.getMessage());
                        }

                        // Invalid cnf - access token binding
                        proof = dPoPProofFactory.createDPoPJWT(htm, htu, accessToken);

                        JWKThumbprintConfirmation invalidCNF = new JWKThumbprintConfirmation(new ECKeyGenerator(Curve.P_256).generate().computeThumbprint());

                        try {
                                verifier.verify(htm, htu, issuer, proof, accessToken, invalidCNF, null, null);
                                fail();
                        } catch (AccessTokenValidationException e) {
                                assertEquals("The DPoP proof JWK doesn't match the JWK SHA-256 thumbprint confirmation", e.getMessage());
                        }
                }
        }


        @Test
        void withoutSingleUseChecker()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                ECKey EC_JWK = new ECKeyGenerator(Curve.P_256).generate();
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2;
                int maxAge = 10;

                for (DPoPCommonVerifier verifier: Arrays.asList(
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                maxAge,
                                null
                        ),
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                null
                        ))) {

                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        // Replay not detected
                        verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                        verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                }
        }


        @Test
        void illegalHTTPMethod()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2;
                int maxAge = 10;

                for (DPoPCommonVerifier verifier: Arrays.asList(
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                maxAge,
                                null
                        ),
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                null
                        ))) {

                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        for (String method: Arrays.asList("", " ", null)) {

                                IllegalArgumentException exception = null;
                                try {
                                        verifier.verify(method, htu, issuer, proof, null, null, null, null);
                                        fail();
                                } catch (IllegalArgumentException e) {
                                        exception = e;
                                }
                                assertEquals("The HTTP request method must not be null or blank", exception.getMessage());
                        }
                }
        }


        @Test
        void nUllURI()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2;
                int maxAge = 10;

                for (DPoPCommonVerifier verifier: Arrays.asList(
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                maxAge,
                                null
                        ),
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                null
                        ))) {

                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        IllegalArgumentException exception = null;
                        try {
                                verifier.verify(htm, null, issuer, proof, null, null, null, null);
                                fail();
                        } catch (IllegalArgumentException e) {
                                exception = e;
                        }
                        assertEquals("The HTTP URI must not be null", exception.getMessage());
                }
        }


        @Test
        void uriQueryAndFragmentIgnored()
                throws Exception {

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2;
                int maxAge = 10;

                for (DPoPCommonVerifier verifier: Arrays.asList(
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                maxAge,
                                null
                        ),
                        new DPoPCommonVerifier(
                                Collections.singleton(JWSAlgorithm.ES256),
                                maxClockSkew,
                                null
                        ))) {

                        SignedJWT proof = dPoPProofFactory.createDPoPJWT(htm, htu);

                        verifier.verify(htm, new URI(htu + "?key=value#fragment"), issuer, proof, null, null, null, null);
                }
        }


        @Test
        void withoutSingleUseCheckerMainConstructor()
                throws Exception {

                Set<JWSAlgorithm> jwsAlgorithms = Collections.singleton(JWSAlgorithm.ES256);

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxClockSkew = 2;
                int maxAge = 10;

                DPoPCommonVerifier verifier = new DPoPCommonVerifier(
                        jwsAlgorithms,
                        maxClockSkew,
                        maxAge,
                        null
                );

                // Pass
                Date now = DateUtils.nowWithSecondsPrecision();
                SignedJWT proof = dPoPProofFactory.createDPoPJWT(new JWTID(), htm, htu, now, null, null);
                verifier.verify(htm, htu, issuer, proof, null, null, null, null);

                // Allow replay
                verifier.verify(htm, htu, issuer, proof, null, null, null, null);

                // iat too old
                Date behindMaxAge = new Date(now.getTime() - (maxAge + 1) * 1000);
                proof = dPoPProofFactory.createDPoPJWT(new JWTID(), htm, htu, behindMaxAge, null, null);
                try {
                        verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: DPoP proof iat too old (>10s)", e.getMessage());
                }

                // iat too far in future - maxClockSkew applies
                Date aheadMaxAge = new Date(now.getTime() + (maxClockSkew + 1) * 1000);
                proof = dPoPProofFactory.createDPoPJWT(new JWTID(), htm, htu, aheadMaxAge, null, null);
                try {
                        verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: DPoP proof iat too far in future (>2s)", e.getMessage());
                }
        }


        @Test
        void withoutSingleUseCheckerDeprecatedConstructor()
                throws Exception {

                Set<JWSAlgorithm> jwsAlgorithms = Collections.singleton(JWSAlgorithm.ES256);

                String htm = "POST";
                URI htu = URI.create("https://c2id.com/token");

                DPoPIssuer issuer = new DPoPIssuer("client-123");
                DPoPProofFactory dPoPProofFactory = new DefaultDPoPProofFactory(
                        EC_JWK,
                        JWSAlgorithm.ES256
                );

                int maxAge = 10;

                DPoPCommonVerifier verifier = new DPoPCommonVerifier(
                        jwsAlgorithms,
                        maxAge,
                        null
                );

                // Pass
                Date now = DateUtils.nowWithSecondsPrecision();
                SignedJWT proof = dPoPProofFactory.createDPoPJWT(new JWTID(), htm, htu, now, null, null);
                verifier.verify(htm, htu, issuer, proof, null, null, null, null);

                // Allow replay
                verifier.verify(htm, htu, issuer, proof, null, null, null, null);

                // iat too old
                Date behindMaxAge = new Date(now.getTime() - (maxAge + 1) * 1000);
                proof = dPoPProofFactory.createDPoPJWT(new JWTID(), htm, htu, behindMaxAge, null, null);
                try {
                        verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: DPoP proof iat too old (>10s)", e.getMessage());
                }

                // iat too far in future
                Date aheadMaxAge = new Date(now.getTime() + (maxAge + 1) * 1000);
                proof = dPoPProofFactory.createDPoPJWT(new JWTID(), htm, htu, aheadMaxAge, null, null);
                try {
                        verifier.verify(htm, htu, issuer, proof, null, null, null, null);
                        fail();
                } catch (InvalidDPoPProofException e) {
                        assertEquals("Invalid DPoP proof: DPoP proof iat too far in future (>10s)", e.getMessage());
                }
        }
}
