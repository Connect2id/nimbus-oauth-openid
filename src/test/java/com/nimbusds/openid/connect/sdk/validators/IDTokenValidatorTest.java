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


import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.*;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import com.nimbusds.jwt.*;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the ID token verifier.
 */
public class IDTokenValidatorTest {


        @Test
        void constant() {

                assertEquals(60, IDTokenValidator.DEFAULT_MAX_CLOCK_SKEW);
        }


        @Test
        void verifyPlain()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                PlainJWT idToken = new PlainJWT(claimsSet);

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID);
                assertEquals(iss, idTokenValidator.getExpectedIssuer());
                assertEquals(clientID, idTokenValidator.getClientID());
                assertNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = idTokenValidator.validate(idToken, null);
                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
        }


        @Test
        void verifyPlainExpired()
                throws Exception {

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() - 5 * 60 * 1000L))
                        .issueTime(new Date(now.getTime() - 10 * 60 * 1000L))
                        .build();

                PlainJWT idToken = new PlainJWT(claimsSet);

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID);

                try {
                        idTokenValidator.validate(idToken, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Expired JWT", e.getMessage());
                }
        }


        @Test
        void verifySigned()
                throws Exception {

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID("1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
                JWKSet jwkSet = new JWKSet(rsaJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claimsSet);
                idToken.sign(new RSASSASigner(rsaJWK));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.RS256, jwkSet);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = idTokenValidator.validate(idToken, null);
                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
        }


        @Test
        void verifySignedWithExplicitTyping()
                throws Exception {

                JOSEObjectType jwtType = new JOSEObjectType("id_token+jwt");

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID("1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
                JWKSet jwkSet = new JWKSet(rsaJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(jwtType).build(), claimsSet);
                idToken.sign(new RSASSASigner(rsaJWK));

                JWSKeySelector<?> jwsKeySelector = new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, new ImmutableJWKSet<>(jwkSet));

                IDTokenValidator idTokenValidator = new IDTokenValidator(jwtType, iss, clientID, jwsKeySelector, null);
                assertEquals(jwtType, idTokenValidator.getExpectedJWTType());
                assertEquals(iss, idTokenValidator.getExpectedIssuer());
                assertEquals(clientID, idTokenValidator.getClientID());
                assertEquals(jwsKeySelector, idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = idTokenValidator.validate(idToken, null);
                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
        }


        @Test
        void verifyBadSigned()
                throws Exception {

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID("1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
                JWKSet jwkSet = new JWKSet(rsaJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claimsSet);
                idToken.sign(new RSASSASigner(rsaJWK));
                idToken = new SignedJWT(idToken.getHeader().toBase64URL(), idToken.getPayload().toBase64URL(), Base64URL.encode("bad-sig"));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.RS256, jwkSet);

                try {
                        idTokenValidator.validate(idToken, null);
                        fail();
                } catch (BadJWSException e) {
                        assertEquals("Signed JWT rejected: Invalid signature", e.getMessage());
                }
        }


        @Test
        void verifyRejectType()
                throws Exception {

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID("1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
                JWKSet jwkSet = new JWKSet(rsaJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .claim("scope", "openid")
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                                                          .type(new JOSEObjectType("at+jwt"))
                                                          .build(),
                                                  claimsSet);
                idToken.sign(new RSASSASigner(rsaJWK));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.RS256, jwkSet);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                try {
                        idTokenValidator.validate(idToken, null);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("JOSE header typ (type) at+jwt not allowed", e.getMessage());
                }
        }


        @Test
        void verifySignedWithNonce()
                throws Exception {

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID("1")
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
                JWKSet jwkSet = new JWKSet(rsaJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .claim("nonce", "xyz")
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claimsSet);
                idToken.sign(new RSASSASigner(rsaJWK));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.RS256, jwkSet);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = idTokenValidator.validate(idToken, new Nonce("xyz"));
                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
                assertEquals(new Nonce("xyz"), idTokenClaimsSet.getNonce());
        }


        @Test
        void verifyHmacWithNonce()
                throws Exception {

                Secret clientSecret = new Secret(ByteUtils.byteLength(256));

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .claim("nonce", "xyz")
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet);
                idToken.sign(new MACSigner(clientSecret.getValueBytes()));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.HS256, clientSecret);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = idTokenValidator.validate(idToken, new Nonce("xyz"));
                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
                assertEquals(new Nonce("xyz"), idTokenClaimsSet.getNonce());
        }


        @Test
        void verifyHmacWithoutNonce()
                throws Exception {

                Secret clientSecret = new Secret(ByteUtils.byteLength(256));

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet);
                idToken.sign(new MACSigner(clientSecret.getValueBytes()));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.HS256, clientSecret);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = idTokenValidator.validate(idToken, null);
                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
                assertNull(idTokenClaimsSet.getNonce());
        }


        @Test
        void verifyHmacWithKeyID()
                throws Exception {

                Secret clientSecret = new Secret(ByteUtils.byteLength(256));

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("key456").build(), claimsSet);
                idToken.sign(new MACSigner(clientSecret.getValueBytes()));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.HS256, clientSecret);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                try {
                        idTokenValidator.validate(idToken, null);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Signed JWT rejected: Another algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }


        @Test
        void verifyHmacWithKeyIDWorkAround()
                throws Exception {

                Secret clientSecret = new Secret(ByteUtils.byteLength(256));

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("key456").build(), claimsSet);
                idToken.sign(new MACSigner(clientSecret.getValueBytes()));

                // Convert client_secret to JSON Web Key (JWK)
                JWK jwk = new OctetSequenceKey.Builder(clientSecret.getValueBytes()).keyID("key456").build();
                JWKSet jwkSet = new JWKSet(jwk);
                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.HS256, jwkSet);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = idTokenValidator.validate(idToken, null);
                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
                assertNull(idTokenClaimsSet.getNonce());
        }


        @Test
        void verifyBadHmac()
                throws Exception {

                Secret clientSecret = new Secret(ByteUtils.byteLength(256));

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet);
                idToken.sign(new MACSigner(new Secret(ByteUtils.byteLength(256)).getValueBytes()));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.HS256, clientSecret);

                try {
                        idTokenValidator.validate(idToken, null);
                        fail();
                } catch (BadJWSException e) {
                        assertEquals("Signed JWT rejected: Invalid signature", e.getMessage());
                }
        }


        @Test
        void verifySecretTooShort()
                throws Exception {

                Secret clientSecret = new Secret(ByteUtils.byteLength(256));

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet);
                idToken.sign(new MACSigner(clientSecret.getValueBytes()));

                // Too short secret
                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.HS256, new Secret(16));

                try {
                        idTokenValidator.validate(idToken, null);
                        fail();
                } catch (KeyLengthException e) {
                        assertEquals("The secret length must be at least 256 bits", e.getMessage());
                }
        }


        @Test
        void verifyRS256WhenHmacIsExpected()
                throws Exception {

                Secret clientSecret = new Secret(ByteUtils.byteLength(256));

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .claim("nonce", "xyz")
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claimsSet);
                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);
                RSAPrivateKey rsaPrivateKey = (RSAPrivateKey)gen.generateKeyPair().getPrivate();
                idToken.sign(new RSASSASigner(rsaPrivateKey));

                IDTokenValidator idTokenValidator = new IDTokenValidator(iss, clientID, JWSAlgorithm.HS256, clientSecret);
                assertNotNull(idTokenValidator.getJWSKeySelector());
                assertNull(idTokenValidator.getJWEKeySelector());

                try {
                        idTokenValidator.validate(idToken, new Nonce("xyz"));
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Signed JWT rejected: Another algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }


        @Test
        void verifyNested()
                throws Exception {

                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);

                // Generate OP key
                KeyPair keyPair = gen.generateKeyPair();
                RSAKey opJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("s1")
                        .keyUse(KeyUse.SIGNATURE)
                        .build();
                final JWKSet opJWKSet = new JWKSet(opJWK);

                // Generate RP key
                keyPair = gen.generateKeyPair();
                RSAKey rpJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("e1")
                        .keyUse(KeyUse.ENCRYPTION)
                        .build();
                final JWKSet rpJWKSet = new JWKSet(rpJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("s1").build(), claimsSet);
                idToken.sign(new RSASSASigner(opJWK));

                JWEObject jweObject = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256).keyID("e1").contentType("JWT").build(), new Payload(idToken));
                jweObject.encrypt(new RSAEncrypter(rpJWK));

                String idTokenString = jweObject.serialize();

                IDTokenValidator verifier = new IDTokenValidator(iss, clientID,
                                                                 new JWSVerificationKeySelector(
                                                                         JWSAlgorithm.RS256,
                                                                         new ImmutableJWKSet(opJWKSet)),
                                                                 new JWEDecryptionKeySelector(
                                                                         JWEAlgorithm.RSA1_5,
                                                                         EncryptionMethod.A128CBC_HS256,
                                                                         new ImmutableJWKSet(rpJWKSet)));

                assertEquals(iss, verifier.getExpectedIssuer());
                assertEquals(clientID, verifier.getClientID());
                assertNotNull(verifier.getJWSKeySelector());
                assertNotNull(verifier.getJWEKeySelector());

                IDTokenClaimsSet idTokenClaimsSet = verifier.validate(JWTParser.parse(idTokenString), null);

                assertEquals(iss, idTokenClaimsSet.getIssuer());
                assertEquals(new Subject("alice"), idTokenClaimsSet.getSubject());
                assertTrue(idTokenClaimsSet.getAudience().contains(new Audience("123")));
                assertNotNull(idTokenClaimsSet.getExpirationTime());
                assertNotNull(idTokenClaimsSet.getIssueTime());
        }


        @Test
        public void testRejectNestedWithoutCtyJWT()
                throws Exception {

                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);

                // Generate OP key
                KeyPair keyPair = gen.generateKeyPair();
                RSAKey opJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("s1")
                        .keyUse(KeyUse.SIGNATURE)
                        .build();
                final JWKSet opJWKSet = new JWKSet(opJWK);

                // Generate RP key
                keyPair = gen.generateKeyPair();
                RSAKey rpJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("e1")
                        .keyUse(KeyUse.ENCRYPTION)
                        .build();
                final JWKSet rpJWKSet = new JWKSet(rpJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10*60*1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("s1").build(), claimsSet);
                idToken.sign(new RSASSASigner(opJWK));

                for (String cty: Arrays.asList("abc", "id_token", "", null)) {
                        JWEObject jweObject = new JWEObject(
                                new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256)
                                        .keyID("e1")
                                        .contentType(cty) // cty header
                                        .build(),
                                new Payload(idToken));
                        jweObject.encrypt(new RSAEncrypter(rpJWK));

                        String idTokenString = jweObject.serialize();

                        IDTokenValidator verifier = new IDTokenValidator(iss, clientID,
                                                                         new JWSVerificationKeySelector(
                                                                                 JWSAlgorithm.RS256,
                                                                                 new ImmutableJWKSet(opJWKSet)),
                                                                         new JWEDecryptionKeySelector(
                                                                                 JWEAlgorithm.RSA1_5,
                                                                                 EncryptionMethod.A128CBC_HS256,
                                                                                 new ImmutableJWKSet(rpJWKSet)));

                        try {
                                verifier.validate(JWTParser.parse(idTokenString), null);
                                fail();
                        } catch (BadJWTException e) {
                                assertEquals("The JWE cty (content type) header of a nested encrypted JWT must be JWT", e.getMessage());
                        }
                }
        }


        @Test
        public void testRejectEncryptedClaimsSetWithoutNestedSignedJWT()
                throws Exception {

                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);

                // Generate OP signing key, which must not be bypassed
                KeyPair keyPair = gen.generateKeyPair();
                RSAKey opJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("s1")
                        .keyUse(KeyUse.SIGNATURE)
                        .build();
                final JWKSet opJWKSet = new JWKSet(opJWK);

                // Generate RP encryption key
                keyPair = gen.generateKeyPair();
                RSAKey rpJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("e1")
                        .keyUse(KeyUse.ENCRYPTION)
                        .build();
                final JWKSet rpJWKSet = new JWKSet(rpJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("mallory")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10*60*1000L))
                        .issueTime(now)
                        .build();

                EncryptedJWT idToken = new EncryptedJWT(
                        new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256)
                                .keyID("e1")
                                .contentType("JWT")
                                .build(),
                        claimsSet);

                idToken.encrypt(new RSAEncrypter(rpJWK));

                IDTokenValidator verifier = new IDTokenValidator(iss, clientID,
                                                                 new JWSVerificationKeySelector(
                                                                         JWSAlgorithm.RS256,
                                                                         new ImmutableJWKSet(opJWKSet)),
                                                                 new JWEDecryptionKeySelector(
                                                                         JWEAlgorithm.RSA1_5,
                                                                         EncryptionMethod.A128CBC_HS256,
                                                                         new ImmutableJWKSet(rpJWKSet)));

                try {
                        verifier.validate(idToken, null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("The payload is not a nested signed JWT", e.getMessage());
                }
        }


        @Test
        void badEncryption()
                throws Exception {

                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);

                // Generate OP key
                KeyPair keyPair = gen.generateKeyPair();
                RSAKey opJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("s1")
                        .keyUse(KeyUse.SIGNATURE)
                        .build();
                final JWKSet opJWKSet = new JWKSet(opJWK);

                // Generate RP key
                keyPair = gen.generateKeyPair();
                RSAKey rpJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("e1")
                        .keyUse(KeyUse.ENCRYPTION)
                        .build();
                final JWKSet rpJWKSet = new JWKSet(rpJWK);


                // Generate bad encryption key
                keyPair = gen.generateKeyPair();
                RSAKey badJWK = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("e1")
                        .keyUse(KeyUse.ENCRYPTION)
                        .build();
                final JWKSet badJWKSet = new JWKSet(rpJWK);

                Issuer iss = new Issuer("https://c2id.com");
                ClientID clientID = new ClientID("123");
                Date now = new Date();

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .issuer(iss.getValue())
                        .subject("alice")
                        .audience(clientID.getValue())
                        .expirationTime(new Date(now.getTime() + 10 * 60 * 1000L))
                        .issueTime(now)
                        .build();

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("s1").build(), claimsSet);
                idToken.sign(new RSASSASigner(opJWK));

                JWEObject jweObject = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256).keyID("e1").contentType("JWT").build(), new Payload(idToken));
                jweObject.encrypt(new RSAEncrypter(badJWK));

                String idTokenString = jweObject.serialize();

                IDTokenValidator verifier = new IDTokenValidator(iss, clientID,
                                                                 new JWSVerificationKeySelector(
                                                                         JWSAlgorithm.RS256,
                                                                         new ImmutableJWKSet(opJWKSet)),
                                                                 new JWEDecryptionKeySelector(
                                                                         JWEAlgorithm.RSA1_5,
                                                                         EncryptionMethod.A128CBC_HS256,
                                                                         new ImmutableJWKSet(rpJWKSet)));

                try {
                        verifier.validate(JWTParser.parse(idTokenString), null);
                        fail();
                } catch (BadJWEException e) {
                        assertEquals("Encrypted JWT rejected: MAC check failed", e.getMessage());
                }
        }


        @Test
        void getSetClockSkew() {

                IDTokenValidator verifier = new IDTokenValidator(new Issuer("https://c2id.com"), new ClientID("123"));
                assertEquals(IDTokenValidator.DEFAULT_MAX_CLOCK_SKEW, verifier.getMaxClockSkew());
                verifier.setMaxClockSkew(30);
                assertEquals(30, verifier.getMaxClockSkew());
        }


        public static Map.Entry<OIDCProviderMetadata, List<RSAKey>> createOPMetadata()
                throws Exception {

                // Generate 2 RSA keys for the OP
                KeyPairGenerator pairGen = KeyPairGenerator.getInstance("RSA");
                pairGen.initialize(1024);
                KeyPair keyPair = pairGen.generateKeyPair();

                final RSAKey rsaJWK1 = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("1")
                        .build();

                keyPair = pairGen.generateKeyPair();

                final RSAKey rsaJWK2 = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("2")
                        .build();

                OIDCProviderMetadata opMetadata = new OIDCProviderMetadata(
                        new Issuer("https://c2id.com"),
                        Collections.singletonList(SubjectType.PUBLIC),
                        URI.create("https://c2id.com/jwks.json"));

                opMetadata.setIDTokenJWSAlgs(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.HS256));
                opMetadata.setIDTokenJWEAlgs(Collections.singletonList(JWEAlgorithm.RSA1_5));
                opMetadata.setIDTokenJWEEncs(Arrays.asList(EncryptionMethod.A128CBC_HS256, EncryptionMethod.A128GCM));
                opMetadata.setTokenEndpointAuthMethods(Collections.singletonList(ClientAuthenticationMethod.CLIENT_SECRET_BASIC));
                opMetadata.applyDefaults();

                return new AbstractMap.SimpleImmutableEntry<>(opMetadata, Arrays.asList(rsaJWK1, rsaJWK2));
        }


        @Test
        void staticFactoryMethodHS256()
                throws Exception {

                // Create OP metadata
                OIDCProviderMetadata opMetadata = createOPMetadata().getKey();

                // Create client registration
                OIDCClientMetadata metadata = new OIDCClientMetadata();
                metadata.setRedirectionURI(URI.create("https://example.com/cb"));
                metadata.setIDTokenJWSAlg(JWSAlgorithm.HS256);
                metadata.applyDefaults();

                OIDCClientInformation clientInfo = new OIDCClientInformation(new ClientID("123"), new Date(), metadata, new Secret(ByteUtils.byteLength(256)));

                // Create validator
                IDTokenValidator v = IDTokenValidator.create(opMetadata, clientInfo, null);
                assertEquals(opMetadata.getIssuer(), v.getExpectedIssuer());
                assertEquals(clientInfo.getID(), v.getClientID());
                assertNotNull(v.getJWSKeySelector());
                assertNull(v.getJWEKeySelector());

                // Check JWS key selector
                List<Key> matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader(JWSAlgorithm.HS256), null);
                assertEquals(1, matches.size());
                assertArrayEquals(clientInfo.getSecret().getValueBytes(), matches.get(0).getEncoded());

                matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("xxx").build(), null);
                assertTrue(matches.isEmpty());


                // Create ID token
                final Date now = new Date();
                final Date inOneHour = new Date(now.getTime() + 3600 * 1000L);
                IDTokenClaimsSet claimsSet = new IDTokenClaimsSet(
                        opMetadata.getIssuer(),
                        new Subject("alice"),
                        new Audience(clientInfo.getID()).toSingleAudienceList(),
                        inOneHour, // exp
                        now); // iat

                SignedJWT idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet.toJWTClaimsSet());
                idToken.sign(new MACSigner(clientInfo.getSecret().getValueBytes()));
                idToken = SignedJWT.parse(idToken.serialize());

                assertEquals(1, v.getJWSKeySelector().selectJWSKeys(idToken.getHeader(), null).size());

                // Validate
                IDTokenClaimsSet validated = v.validate(idToken, null);
                assertEquals(claimsSet.getIssuer(), validated.getIssuer());
                assertEquals(claimsSet.getSubject(), validated.getSubject());
                assertEquals(claimsSet.getAudience().get(0), validated.getAudience().get(0));
                assertEquals(1, validated.getAudience().size());
                assertEquals(claimsSet.getExpirationTime(), validated.getExpirationTime());
                assertEquals(claimsSet.getIssueTime(), validated.getIssueTime());

                // Sign ID token with invalid RSA key
                KeyPairGenerator pairGen = KeyPairGenerator.getInstance("RSA");
                pairGen.initialize(2048);
                KeyPair keyPair = pairGen.generateKeyPair();

                final RSAKey badKey = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("1")
                        .build();

                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(badKey.getKeyID()).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(badKey));
                assertEquals(JWSObject.State.SIGNED, idToken.getState());

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Signed JWT rejected: Another algorithm expected, or no matching key(s) found", e.getMessage());
                }

                // Sign ID token with bad HMAC key
                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("XXXXXXX").build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new MACSigner("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
                assertEquals(JWSObject.State.SIGNED, idToken.getState());

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Signed JWT rejected: Another algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }
}
