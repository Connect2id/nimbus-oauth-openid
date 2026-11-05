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
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.oauth2.sdk.dpop.DefaultDPoPProofFactory;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.JWTID;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.DPoPAccessToken;
import com.nimbusds.openid.connect.sdk.Nonce;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class DPoPProofClaimsSetVerifierTest {


        private static final DPoPIssuer ISSUER = new DPoPIssuer(new ClientID("123"));


        private static final int MAX_CLOCK_SKEW_SECONDS = 5;


        private static final int MAX_AGE_SECONDS = 60;


        private static Date addSeconds(final Date date, final long seconds) {
                return new Date(date.getTime() + seconds * 1000);
        }


        private static Date removeSeconds(final Date date, final long seconds) {
                return new Date(date.getTime() - seconds * 1000);
        }


        @Test
        void rejectMaxAgeShorterThanMaxClockSkew() {

                try {
                        new DPoPProofClaimsSetVerifier(URI.create("https://c2id.com/token"), "POST", null, 5, 4, false, null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The iat max age must be greater than or equal to the iat max clock skew", e.getMessage());
                }
        }


        @Test
        void forTimeRangesOfIAT()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);

                Date now = new Date();
                List<Date> acceptedIATs = Arrays.asList(
                        now, // now
                        addSeconds(now, 4), // in future < 5 seconds
                        addSeconds(now, 3),
                        addSeconds(now, 2),
                        addSeconds(now, 1),
                        removeSeconds(now, 1), // in past < 60 seconds
                        removeSeconds(now, 10),
                        removeSeconds(now, 59)
                );

                for (Date acceptedIAT: acceptedIATs) {

                        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                                .claim("htm", method)
                                .claim("htu", endpoint.toString())
                                .issueTime(acceptedIAT)
                                .jwtID(jti.getValue())
                                .build();

                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                }

                now = new Date();
                List<Date> tooFarInFutureIAT = Arrays.asList(
                        addSeconds(now, MAX_CLOCK_SKEW_SECONDS + 1),
                        addSeconds(now, MAX_CLOCK_SKEW_SECONDS + 2),
                        addSeconds(now, MAX_CLOCK_SKEW_SECONDS + 10)
                );

                for (Date rejectedIAT: tooFarInFutureIAT) {

                        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                                .claim("htm", method)
                                .claim("htu", endpoint.toString())
                                .issueTime(rejectedIAT)
                                .jwtID(jti.getValue())
                                .build();

                        try {
                                new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                        .verify(claimsSet, new DPoPProofContext(ISSUER));
                                fail();
                        } catch (BadJWTException e) {
                                assertEquals("DPoP proof iat too far in future (>5s)", e.getMessage());
                        }
                }

                now = new Date();
                List<Date> tooOldIAT = Arrays.asList(
                        removeSeconds(now, MAX_AGE_SECONDS + 1),
                        removeSeconds(now, MAX_AGE_SECONDS + 2),
                        removeSeconds(now, MAX_AGE_SECONDS + 10)
                );

                for (Date rejectedIAT: tooOldIAT) {

                        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                                .claim("htm", method)
                                .claim("htu", endpoint.toString())
                                .issueTime(rejectedIAT)
                                .jwtID(jti.getValue())
                                .build();

                        try {
                                new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                        .verify(claimsSet, new DPoPProofContext(ISSUER));
                                fail();
                        } catch (BadJWTException e) {
                                assertEquals("DPoP proof iat too old (>60s)", e.getMessage());
                        }
                }
        }


        @Test
        void forTimeRangesOfIATMaxClockSkewEqualsMaxAge()
                throws Exception {

                final long maxClockSkewSeconds = 5;
                final long maxAgeSeconds = maxClockSkewSeconds;

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(5);

                Date now = new Date();
                List<Date> acceptedIATs = Arrays.asList(
                        now, // now
                        addSeconds(now, 4), // in future < 5 seconds
                        addSeconds(now, 3),
                        addSeconds(now, 2),
                        addSeconds(now, 1),
                        removeSeconds(now, 1), // in past < 5 seconds
                        removeSeconds(now, 2),
                        removeSeconds(now, 3),
                        removeSeconds(now, 4)
                );

                for (Date acceptedIAT: acceptedIATs) {

                        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                                .claim("htm", method)
                                .claim("htu", endpoint.toString())
                                .issueTime(acceptedIAT)
                                .jwtID(jti.getValue())
                                .build();

                        new DPoPProofClaimsSetVerifier(endpoint, method, null, maxClockSkewSeconds, maxAgeSeconds, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                }

                now = new Date();
                List<Date> tooFarInFutureIAT = Arrays.asList(
                        addSeconds(now, maxClockSkewSeconds + 1),
                        addSeconds(now, maxClockSkewSeconds + 2),
                        addSeconds(now, maxClockSkewSeconds + 10)
                );

                for (Date rejectedIAT: tooFarInFutureIAT) {

                        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                                .claim("htm", method)
                                .claim("htu", endpoint.toString())
                                .issueTime(rejectedIAT)
                                .jwtID(jti.getValue())
                                .build();

                        try {
                                new DPoPProofClaimsSetVerifier(endpoint, method, null, maxClockSkewSeconds, maxAgeSeconds, false, null)
                                        .verify(claimsSet, new DPoPProofContext(ISSUER));
                                fail();
                        } catch (BadJWTException e) {
                                assertEquals("DPoP proof iat too far in future (>5s)", e.getMessage());
                        }
                }

                now = new Date();
                List<Date> tooOldIAT = Arrays.asList(
                        removeSeconds(now, maxAgeSeconds + 1),
                        removeSeconds(now, maxAgeSeconds + 2),
                        removeSeconds(now, maxAgeSeconds + 10)
                );

                for (Date rejectedIAT: tooOldIAT) {

                        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                                .claim("htm", method)
                                .claim("htu", endpoint.toString())
                                .issueTime(rejectedIAT)
                                .jwtID(jti.getValue())
                                .build();

                        try {
                                new DPoPProofClaimsSetVerifier(endpoint, method, null, maxClockSkewSeconds, maxAgeSeconds, false, null)
                                        .verify(claimsSet, new DPoPProofContext(ISSUER));
                                fail();
                        } catch (BadJWTException e) {
                                assertEquals("DPoP proof iat too old (>5s)", e.getMessage());
                        }
                }
        }


        @Test
        void forTimeRangesOfIATDeprecated()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                List<Date> acceptedIATs = Arrays.asList(
                        now, // now
                        addSeconds(now, 4), // in future < 5 seconds
                        addSeconds(now, 3),
                        addSeconds(now, 2),
                        addSeconds(now, 1),
                        removeSeconds(now, 1), // in past < 5 seconds
                        removeSeconds(now, 2),
                        removeSeconds(now, 3),
                        removeSeconds(now, 4)
                );

                for (Date acceptedIAT: acceptedIATs) {

                        JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                                .claim("htm", method)
                                .claim("htu", endpoint.toString())
                                .issueTime(acceptedIAT)
                                .jwtID(jti.getValue())
                                .build();

                        // Deprecated constructor
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                }
        }


        @Test
        void passContextReceiverMustReferenceJWTClaimsSet()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                DPoPProofContext ctx = new DPoPProofContext(ISSUER);
                new DPoPProofClaimsSetVerifier(endpoint, method, Collections.emptySet(), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                        .verify(claimsSet, ctx);
                assertEquals(ISSUER, ctx.getIssuer());
                assertEquals(claimsSet, ctx.getJWTClaimsSet());
                assertNull(ctx.getAccessTokenHash());

                // Deprecated constructor
                ctx = new DPoPProofContext(ISSUER);
                new DPoPProofClaimsSetVerifier(endpoint, method, Collections.emptySet(), MAX_CLOCK_SKEW_SECONDS, false, null)
                        .verify(claimsSet, ctx);
                assertEquals(ISSUER, ctx.getIssuer());
                assertEquals(claimsSet, ctx.getJWTClaimsSet());
                assertNull(ctx.getAccessTokenHash());
        }


        @Test
        void failContextReceiverMustReferenceJWTClaimsSet() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", "XXX") // not accepted
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                DPoPProofContext ctx = new DPoPProofContext(ISSUER);
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, Collections.emptySet(), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, ctx);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT htm claim value rejected", e.getMessage());
                }
                assertEquals(ISSUER, ctx.getIssuer());
                assertEquals(claimsSet, ctx.getJWTClaimsSet());
                assertNull(ctx.getAccessTokenHash());

                // Deprecated constructor
                ctx = new DPoPProofContext(ISSUER);
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, Collections.emptySet(), MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, ctx);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT htm claim value rejected", e.getMessage());
                }
                assertEquals(ISSUER, ctx.getIssuer());
                assertEquals(claimsSet, ctx.getJWTClaimsSet());
                assertNull(ctx.getAccessTokenHash());
        }


        @Test
        void passWithNonce()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                Nonce nonce = new Nonce();
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .claim("nonce", nonce.getValue())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                new DPoPProofClaimsSetVerifier(endpoint, method, Collections.singleton(nonce), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                        .verify(claimsSet, new DPoPProofContext(ISSUER));

                // Deprecated constructor
                new DPoPProofClaimsSetVerifier(endpoint, method, Collections.singleton(nonce), MAX_CLOCK_SKEW_SECONDS, false, null)
                        .verify(claimsSet, new DPoPProofContext(ISSUER));
        }


        @Test
        void passWithSetOfAcceptedNonces()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                Nonce nonce = new Nonce();
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .claim("nonce", nonce.getValue())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                new DPoPProofClaimsSetVerifier(endpoint, method, new HashSet<>(Arrays.asList(nonce, new Nonce())), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                        .verify(claimsSet, new DPoPProofContext(ISSUER));

                new DPoPProofClaimsSetVerifier(endpoint, method, new HashSet<>(Arrays.asList(new Nonce(), nonce, new Nonce(), new Nonce())), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                        .verify(claimsSet, new DPoPProofContext(ISSUER));

                // Deprecated constructor
                new DPoPProofClaimsSetVerifier(endpoint, method, new HashSet<>(Arrays.asList(nonce, new Nonce())), MAX_CLOCK_SKEW_SECONDS, false, null)
                        .verify(claimsSet, new DPoPProofContext(ISSUER));

                new DPoPProofClaimsSetVerifier(endpoint, method, new HashSet<>(Arrays.asList(new Nonce(), nonce, new Nonce(), new Nonce())), MAX_CLOCK_SKEW_SECONDS, false, null)
                        .verify(claimsSet, new DPoPProofContext(ISSUER));
        }


        @Test
        void passWithSetOfAcceptedNoncesIncludingNullValue()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                Nonce nonce = new Nonce();
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .claim("nonce", nonce.getValue())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                new DPoPProofClaimsSetVerifier(endpoint, method, new HashSet<>(Arrays.asList(nonce, new Nonce(), new Nonce(), null)), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                        .verify(claimsSet, new DPoPProofContext(ISSUER));
        }


        @Test
        void invalid_method() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", "PUT") // different method
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT htm claim value rejected", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT htm claim value rejected", e.getMessage());
                }
        }


        @Test
        void invalid_endpoint() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", URI.create("https://example.com").toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT htu claim value rejected", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT htu claim value rejected", e.getMessage());
                }
        }


        @Test
        void invalid_nonce() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                Nonce nonce = new Nonce();
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .claim("nonce", nonce.getValue())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, new HashSet<>(Arrays.asList(new Nonce(), new Nonce())), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT nonce claim value rejected", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, new HashSet<>(Arrays.asList(new Nonce(), new Nonce())), MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT nonce claim value rejected", e.getMessage());
                }
        }


        @Test
        void nonce_not_expected() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                Nonce nonce = new Nonce();
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .claim("nonce", nonce.getValue())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT has prohibited claims: [nonce]", e.getMessage());
                }

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, Collections.emptySet(), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT has prohibited claims: [nonce]", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT has prohibited claims: [nonce]", e.getMessage());
                }

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, Collections.emptySet(), MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT has prohibited claims: [nonce]", e.getMessage());
                }
        }


        @Test
        void htm_missing() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [htm]", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [htm]", e.getMessage());
                }
        }


        @Test
        void htu_missing() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", "PUT")
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [htu]", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [htu]", e.getMessage());
                }
        }


        private static JWTClaimsSet claimsSetWithHTU(final String method, final String htu) {

               return new JWTClaimsSet.Builder()
                       .claim("htm", method)
                       .claim("htu", htu)
                       .issueTime(new Date())
                       .jwtID(new JWTID(12).getValue())
                       .build();
        }


        @Test
        void htu_variousPathsAccepted()
                throws Exception {

                String method = "GET";

                for (String path: Arrays.asList(

                        "/user/a%3Db",
                        "/user/a=b",

                        "/user/B%24_C_123",
                        "/user/some%20path",
                        "/user/a%2Fb",
                        "/user/B$_C_123")) {

                        URI htu = URI.create("https://api.example.com" + path);

                        new DPoPProofClaimsSetVerifier(htu, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSetWithHTU(method, htu.toString()), new DPoPProofContext(ISSUER));

                        // Deprecated constructor
                        new DPoPProofClaimsSetVerifier(htu, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSetWithHTU(method, htu.toString()), new DPoPProofContext(ISSUER));
                }
        }


        @Test
        void htu_decodedPathNotAccepted() {

                String method = "GET";
                URI endpoint = URI.create("https://api.example.com/user/B%24_C_123");
                JWTClaimsSet claimsSet = claimsSetWithHTU(method, "https://api.example.com/user/B$_C_123");

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException ex) {
                        assertEquals("JWT htu claim value rejected", ex.getMessage());
                }
        }


        @Test
        void nonce_missing() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                Set<Nonce> nonceSet = new HashSet<>(Arrays.asList(new Nonce(), new Nonce()));

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [nonce]", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [nonce]", e.getMessage());
                }
        }


        @Test
        void nonce_empty() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .claim("nonce", "")
                        .jwtID(jti.getValue())
                        .build();

                Set<Nonce> nonceSet = new HashSet<>(Arrays.asList(new Nonce(), new Nonce()));

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT nonce claim", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT nonce claim", e.getMessage());
                }
        }


        @Test
        void nonce_blank() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .claim("nonce", "   ")
                        .jwtID(jti.getValue())
                        .build();

                Set<Nonce> nonceSet = new HashSet<>(Arrays.asList(new Nonce(), new Nonce()));
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT nonce claim", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT nonce claim", e.getMessage());
                }
        }


        @Test
        void nonce_not_string() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .claim("nonce", true)
                        .jwtID(jti.getValue())
                        .build();

                Set<Nonce> nonceSet = new HashSet<>(Arrays.asList(new Nonce(), new Nonce()));

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT nonce claim", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, nonceSet, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT nonce claim", e.getMessage());
                }
        }


        @Test
        void iat_missing() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [iat]", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [iat]", e.getMessage());
                }
        }


        @Test
        void jti_missing() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [jti]", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, false, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [jti]", e.getMessage());
                }
        }


        @Test
        void ath_missing() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, true, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [ath]", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, true, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT missing required claims: [ath]", e.getMessage());
                }
        }


        @Test
        void ath_empty() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .claim("ath", "")
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, true, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT ath claim", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, true, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT ath claim", e.getMessage());
                }
        }


        @Test
        void ath_not_string() {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .claim("htm", method)
                        .claim("htu", endpoint.toString())
                        .issueTime(now)
                        .jwtID(jti.getValue())
                        .claim("ath", true)
                        .build();

                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, true, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT ath claim", e.getMessage());
                }

                // Deprecated constructor
                try {
                        new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, true, null)
                                .verify(claimsSet, new DPoPProofContext(ISSUER));
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Illegal JWT ath claim", e.getMessage());
                }
        }


        @Test
        void ath()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                JWTID jti = new JWTID(12);
                Date now = new Date();

                AccessToken token = new DPoPAccessToken("iat5luciwooSa8Ogh5eweicahG8soo8a");

                JWTClaimsSet claimsSet = new DefaultDPoPProofFactory(
                        new ECKeyGenerator(Curve.P_256).generate(),
                        JWSAlgorithm.ES256
                )
                        .createDPoPJWT(jti, method, endpoint, now, token)
                        .getJWTClaimsSet();

                DPoPProofClaimsSetVerifier verifier = new DPoPProofClaimsSetVerifier(endpoint, method, null, MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, true, null);

                // Pass
                DPoPProofContext context = new DPoPProofContext(ISSUER);

                verifier.verify(claimsSet, context);

                assertEquals(new Base64URL(claimsSet.getStringClaim("ath")), context.getAccessTokenHash());
        }


        @Test
        void ath_with_nonce()
                throws Exception {

                String method = "POST";
                URI endpoint = URI.create("https://c2id.com/token");
                Nonce nonce = new Nonce();
                JWTID jti = new JWTID(12);
                Date now = new Date();

                AccessToken token = new DPoPAccessToken("iat5luciwooSa8Ogh5eweicahG8soo8a");

                JWTClaimsSet claimsSet = new DefaultDPoPProofFactory(
                        new ECKeyGenerator(Curve.P_256).generate(),
                        JWSAlgorithm.ES256
                )
                        .createDPoPJWT(jti, method, endpoint, now, token, nonce)
                        .getJWTClaimsSet();

                DPoPProofClaimsSetVerifier verifier = new DPoPProofClaimsSetVerifier(endpoint, method, Collections.singleton(nonce), MAX_CLOCK_SKEW_SECONDS, MAX_AGE_SECONDS, true, null);

                // Pass
                DPoPProofContext context = new DPoPProofContext(ISSUER);

                verifier.verify(claimsSet, context);

                assertEquals(new Base64URL(claimsSet.getStringClaim("ath")), context.getAccessTokenHash());
        }
}
