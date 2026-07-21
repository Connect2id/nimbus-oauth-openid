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

package com.nimbusds.openid.connect.sdk.validators;


import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.Nonce;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the ID token claims verifier.
 */
class IDTokenClaimsVerifierTest {


        @Test
        void happyMinimalWithNonce()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .issueTime(iat)
                        .claim("nonce", nonce.getValue())
                        .build();

                verifier.verify(claimsSet, null);
        }


        @Test
        void happyMinimalWithoutNonce()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, null, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNull(verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .issueTime(iat)
                        .build();

                verifier.verify(claimsSet, null);
        }


        @Test
        void missingIssuer() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, null, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNull(verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .issueTime(iat)
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT issuer (iss) claim", e.getMessage());
                }
        }


        @Test
        void missingSubject() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, null, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNull(verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .issueTime(iat)
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT subject (sub) claim", e.getMessage());
                }
        }


        @Test
        void missingAudience() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, null, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNull(verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .expirationTime(exp)
                        .issueTime(iat)
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT audience (aud) claim", e.getMessage());
                }
        }


        @Test
        void missingExpirationTime() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, null, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNull(verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .issueTime(iat)
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT expiration (exp) claim", e.getMessage());
                }
        }


        @Test
        void missingIssueTime() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, null, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNull(verifier.getExpectedNonce());

                Date now = new Date();
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT issue time (iat) claim", e.getMessage());
                }
        }


        @Test
        void missingNonce() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .issueTime(iat)
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Missing JWT nonce (nonce) claim", e.getMessage());
                }
        }


        @Test
        void unexpectedIssuer() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer("https://other-issuer.com")
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .issueTime(iat)
                        .claim("nonce", nonce.getValue())
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Unexpected JWT issuer: https://other-issuer.com", e.getMessage());
                }
        }


        @Test
        void audienceMismatch() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience("789")
                        .expirationTime(exp)
                        .issueTime(iat)
                        .claim("nonce", nonce.getValue())
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Unexpected JWT audience: [789]", e.getMessage());
                }
        }


        @Test
        void multipleAudienceMismatch() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(Arrays.asList("456", "789"))
                        .expirationTime(exp)
                        .issueTime(iat)
                        .claim("nonce", nonce.getValue())
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Unexpected JWT audience: [456, 789]", e.getMessage());
                }
        }


        @Test
        void azpNotRequiredWithMultipleAudiences()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, null, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNull(verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(Arrays.asList(clientID.getValue(), "456", "789"))
                        .expirationTime(exp)
                        .issueTime(iat)
                        .build();

                verifier.verify(claimsSet, null);
        }


        @Test
        void azpDoesNotMatchClientID()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(Arrays.asList(clientID.getValue(), "456"))
                        .claim("azp", "456")
                        .expirationTime(exp)
                        .issueTime(iat)
                        .claim("nonce", nonce.getValue())
                        .build();

                verifier.verify(claimsSet, null);
        }


        @Test
        void azpNotString() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(Arrays.asList(clientID.getValue(), "456"))
                        .claim("azp", 1000)
                        .expirationTime(exp)
                        .issueTime(iat)
                        .claim("nonce", nonce.getValue())
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Invalid JWT authorized party (azp) claim: The azp claim is not a String", e.getMessage());
                }
        }


        @Test
        void expired() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                final Date now = new Date();
                final Date oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000L);
                final Date twoHoursAgo = new Date(now.getTime() - 2 * 60 * 60 * 1000L);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(oneHourAgo)
                        .issueTime(twoHoursAgo)
                        .claim("nonce", nonce.getValue())
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Expired JWT", e.getMessage());
                }
        }


        @Test
        void issueTimeAhead() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                final Date now = new Date();
                final Date inOneHour = new Date(now.getTime() + 60 * 60 * 1000L);
                final Date inTwoHours = new Date(now.getTime() + 2 * 60 * 60 * 1000L);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(inTwoHours)
                        .issueTime(inOneHour)
                        .claim("nonce", nonce.getValue())
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT issue time ahead of current time", e.getMessage());
                }
        }


        @Test
        void issueTimeImmediately()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                final Date now = new Date();
                final Date inTwoHours = new Date(now.getTime() + 2 * 60 * 60 * 1000L);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(inTwoHours)
                        .issueTime(now)
                        .claim("nonce", nonce.getValue())
                        .build();

                verifier.verify(claimsSet, null);
        }


        @Test
        void unexpectedNonce() {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 0);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                Date now = new Date();
                Date iat = new Date(now.getTime() - 5 * 60 * 1000);
                Date exp = new Date(now.getTime() + 5 * 60 * 1000);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(exp)
                        .issueTime(iat)
                        .claim("nonce", "xxx")
                        .build();

                try {
                        verifier.verify(claimsSet, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Unexpected JWT nonce (nonce) claim: xxx", e.getMessage());
                }
        }


        @Test
        void issuedAtWithPositiveClockSkew()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 60);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                final Date now = new Date();
                final Date in30Seconds = new Date(now.getTime() + 30 * 1000L);
                final Date inOneHour = new Date(now.getTime() + 60 * 60 * 1000L);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(inOneHour)
                        .issueTime(in30Seconds)
                        .claim("nonce", nonce.getValue())
                        .build();

                verifier.verify(claimsSet, null);
        }


        @Test
        void expirationWithNegativeClockSkew()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Nonce nonce = new Nonce("xyz");

                IDTokenClaimsVerifier verifier = new IDTokenClaimsVerifier(iss, clientID, nonce, 60);

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertEquals(nonce, verifier.getExpectedNonce());

                final Date now = new Date();
                final Date oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000L);
                final Date before30Seconds = new Date(now.getTime() - 30 * 1000L);

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(before30Seconds)
                        .issueTime(oneHourAgo)
                        .claim("nonce", nonce.getValue())
                        .build();

                verifier.verify(claimsSet, null);
        }
}
