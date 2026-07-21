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
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.BadJWSException;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.*;

import static net.jadler.Jadler.*;
import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the static factory method with HTTP retrieval of remote OP JWK set to complete ID token
 * validation.
 */
class IDTokenValidatorWithHTTPTest {


        @BeforeEach
        void setUp() {
                initJadler();
        }


        @AfterEach
        void tearDown() {
                closeJadler();
        }


        private Map.Entry<OIDCProviderMetadata, List<RSAKey>> createOPMetadata()
                throws Exception {

                // Generate 2 RSA keys for the OP
                KeyPairGenerator pairGen = KeyPairGenerator.getInstance("RSA");
                pairGen.initialize(2048);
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
                        new Issuer("http://localhost:" + port()),
                        Collections.singletonList(SubjectType.PUBLIC),
                        URI.create("http://localhost:" + port() + "/jwks.json"));

                opMetadata.setIDTokenJWSAlgs(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.HS256));
                opMetadata.setIDTokenJWEAlgs(Collections.singletonList(JWEAlgorithm.RSA1_5));
                opMetadata.setIDTokenJWEEncs(Arrays.asList(EncryptionMethod.A128CBC_HS256, EncryptionMethod.A128GCM));
                opMetadata.setTokenEndpointAuthMethods(Collections.singletonList(ClientAuthenticationMethod.CLIENT_SECRET_BASIC));
                opMetadata.applyDefaults();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/jwks.json")
                        .respond()
                        .withStatus(200)
                        .withHeader("Content-Type", "application/json")
                        .withBody(JSONObjectUtils.toJSONString(new JWKSet(Arrays.asList(rsaJWK1, rsaJWK2)).toJSONObject()));

                return new AbstractMap.SimpleImmutableEntry<>(opMetadata, Arrays.asList(rsaJWK1, rsaJWK2));
        }


        @Test
        void staticFactoryMethodRS256()
                throws Exception {

                // Create OP metadata
                Map.Entry<OIDCProviderMetadata, List<RSAKey>> opInfo = createOPMetadata();
                OIDCProviderMetadata opMetadata = opInfo.getKey();
                RSAKey rsaKey1 = opInfo.getValue().get(0);
                RSAKey rsaKey2 = opInfo.getValue().get(1);

                // Create client registration
                OIDCClientMetadata metadata = new OIDCClientMetadata();
                metadata.setRedirectionURI(URI.create("https://example.com/cb"));
                metadata.applyDefaults();

                OIDCClientInformation clientInfo = new OIDCClientInformation(new ClientID("123"), new Date(), metadata, new Secret());

                // Create validator
                IDTokenValidator v = IDTokenValidator.create(opMetadata, clientInfo, null);
                assertEquals(opMetadata.getIssuer(), v.getExpectedIssuer());
                assertEquals(clientInfo.getID(), v.getClientID());
                assertNotNull(v.getJWSKeySelector());
                assertNull(v.getJWEKeySelector());

                // Check JWS key selector
                List<Key> matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), null);
                assertEquals(1, matches.size());
                matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey2.getKeyID()).build(), null);
                assertEquals(1, matches.size());
                matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), null);
                assertEquals(2, matches.size());


                // Create ID token
                final Date now = new Date();
                final Date inOneHour = new Date(now.getTime() + 3600 * 1000L);
                IDTokenClaimsSet claimsSet = new IDTokenClaimsSet(
                        opMetadata.getIssuer(),
                        new Subject("alice"),
                        new Audience(clientInfo.getID()).toSingleAudienceList(),
                        inOneHour, // exp
                        now); // iat

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                // Validate
                IDTokenClaimsSet validated = v.validate(idToken, null);
                assertEquals(claimsSet.getIssuer(), validated.getIssuer());
                assertEquals(claimsSet.getSubject(), validated.getSubject());
                assertEquals(claimsSet.getAudience().get(0), validated.getAudience().get(0));
                assertEquals(1, validated.getAudience().size());
                assertEquals(claimsSet.getExpirationTime(), validated.getExpirationTime());
                assertEquals(claimsSet.getIssueTime(), validated.getIssueTime());

                // Create an ID token with unspecified key ID
                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                // Validate again
                validated = v.validate(idToken, null);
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

                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(badKey));

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJWSException e) {
                        assertEquals("Signed JWT rejected: Invalid signature", e.getMessage());
                }

                // Sign ID token with RSA key with unexpected key ID
                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("XXXXXXX").build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Signed JWT rejected: Another algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }


        @Test
        void staticFactoryMethodNestedJWSJWE()
                throws Exception {

                // Create OP metadata
                Map.Entry<OIDCProviderMetadata, List<RSAKey>> opInfo = createOPMetadata();
                OIDCProviderMetadata opMetadata = opInfo.getKey();
                RSAKey rsaKey1 = opInfo.getValue().get(0);
                RSAKey rsaKey2 = opInfo.getValue().get(1);

                // Create client registration
                KeyPairGenerator pairGen = KeyPairGenerator.getInstance("RSA");
                pairGen.initialize(2048);
                KeyPair clientKeyPair = pairGen.generateKeyPair();

                final RSAKey clientJWK = new RSAKey.Builder((RSAPublicKey)clientKeyPair.getPublic())
                        .privateKey((RSAPrivateKey)clientKeyPair.getPrivate())
                        .keyID("e1")
                        .build();

                OIDCClientMetadata metadata = new OIDCClientMetadata();
                metadata.setRedirectionURI(URI.create("https://example.com/cb"));
                metadata.setIDTokenJWSAlg(JWSAlgorithm.RS256);
                metadata.setIDTokenJWEAlg(JWEAlgorithm.RSA1_5);
                metadata.setIDTokenJWEEnc(EncryptionMethod.A128CBC_HS256);
                metadata.applyDefaults();

                OIDCClientInformation clientInfo = new OIDCClientInformation(new ClientID("123"), new Date(), metadata, new Secret());

                // Create validator
                IDTokenValidator v = IDTokenValidator.create(opMetadata, clientInfo, new ImmutableJWKSet(new JWKSet(clientJWK)));
                assertEquals(opMetadata.getIssuer(), v.getExpectedIssuer());
                assertEquals(clientInfo.getID(), v.getClientID());
                assertNotNull(v.getJWSKeySelector());
                assertNotNull(v.getJWEKeySelector());

                // Check JWS key selector
                List<Key> matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), null);
                assertEquals(1, matches.size());
                matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey2.getKeyID()).build(), null);
                assertEquals(1, matches.size());
                matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), null);
                assertEquals(2, matches.size());

                // Check JWE key selector
                matches = v.getJWEKeySelector().selectJWEKeys(new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256).keyID("e1").build(), null);
                assertEquals(1, matches.size());


                // Create ID token
                final Date now = new Date();
                final Date inOneHour = new Date(now.getTime() + 3600 * 1000L);
                IDTokenClaimsSet claimsSet = new IDTokenClaimsSet(
                        opMetadata.getIssuer(),
                        new Subject("alice"),
                        new Audience(clientInfo.getID()).toSingleAudienceList(),
                        inOneHour, // exp
                        now); // iat

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                // Encrypt with client public RSA key
                JWEObject encrypted = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256).keyID("e1").build(), new Payload(idToken));
                encrypted.encrypt(new RSAEncrypter(clientJWK));

                // Validate
                IDTokenClaimsSet validated = v.validate(idToken, null);
                assertEquals(claimsSet.getIssuer(), validated.getIssuer());
                assertEquals(claimsSet.getSubject(), validated.getSubject());
                assertEquals(claimsSet.getAudience().get(0), validated.getAudience().get(0));
                assertEquals(1, validated.getAudience().size());
                assertEquals(claimsSet.getExpirationTime(), validated.getExpirationTime());
                assertEquals(claimsSet.getIssueTime(), validated.getIssueTime());

                // Create an ID token with unspecified key ID
                idToken = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));
                encrypted = new JWEObject(new JWEHeader(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256), new Payload(idToken));
                encrypted.encrypt(new RSAEncrypter(clientJWK));

                // Validate again
                validated = v.validate(idToken, null);
                assertEquals(claimsSet.getIssuer(), validated.getIssuer());
                assertEquals(claimsSet.getSubject(), validated.getSubject());
                assertEquals(claimsSet.getAudience().get(0), validated.getAudience().get(0));
                assertEquals(1, validated.getAudience().size());
                assertEquals(claimsSet.getExpirationTime(), validated.getExpirationTime());
                assertEquals(claimsSet.getIssueTime(), validated.getIssueTime());

                // Sign ID token with invalid RSA key
                KeyPair keyPair = pairGen.generateKeyPair();

                final RSAKey badKey = new RSAKey.Builder((RSAPublicKey)keyPair.getPublic())
                        .privateKey((RSAPrivateKey)keyPair.getPrivate())
                        .keyID("1")
                        .build();

                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(badKey));

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJWSException e) {
                        assertEquals("Signed JWT rejected: Invalid signature", e.getMessage());
                }

                // Sign ID token with RSA key with unexpected key ID
                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("XXXXXXX").build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Signed JWT rejected: Another algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }


        @Test
        void staticFactoryMethodRS256ResolveFromIssuer()
                throws Exception {

                // Create OP metadata
                Map.Entry<OIDCProviderMetadata, List<RSAKey>> opInfo = createOPMetadata();
                OIDCProviderMetadata opMetadata = opInfo.getKey();
                RSAKey rsaKey1 = opInfo.getValue().get(0);
                RSAKey rsaKey2 = opInfo.getValue().get(1);

                // Create client registration
                OIDCClientMetadata metadata = new OIDCClientMetadata();
                metadata.setRedirectionURI(URI.create("https://example.com/cb"));
                metadata.applyDefaults();

                OIDCClientInformation clientInfo = new OIDCClientInformation(new ClientID("123"), new Date(), metadata, new Secret());

                // OP Configuration endpoint
                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/.well-known/openid-configuration")
                        .respond()
                        .withStatus(200)
                        .withContentType("application/json")
                        .withBody(opMetadata.toJSONObject().toJSONString());

                // Create validator
                IDTokenValidator v = IDTokenValidator.create(new Issuer("http://localhost:" + port()), clientInfo);
                assertEquals(opMetadata.getIssuer(), v.getExpectedIssuer());
                assertEquals(clientInfo.getID(), v.getClientID());
                assertNotNull(v.getJWSKeySelector());
                assertNull(v.getJWEKeySelector());

                // Check JWS key selector
                List<Key> matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), null);
                assertEquals(1, matches.size());
                matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey2.getKeyID()).build(), null);
                assertEquals(1, matches.size());
                matches = v.getJWSKeySelector().selectJWSKeys(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), null);
                assertEquals(2, matches.size());


                // Create ID token
                final Date now = new Date();
                final Date inOneHour = new Date(now.getTime() + 3600 * 1000L);
                IDTokenClaimsSet claimsSet = new IDTokenClaimsSet(
                        opMetadata.getIssuer(),
                        new Subject("alice"),
                        new Audience(clientInfo.getID()).toSingleAudienceList(),
                        inOneHour, // exp
                        now); // iat

                SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                // Validate
                IDTokenClaimsSet validated = v.validate(idToken, null);
                assertEquals(claimsSet.getIssuer(), validated.getIssuer());
                assertEquals(claimsSet.getSubject(), validated.getSubject());
                assertEquals(claimsSet.getAudience().get(0), validated.getAudience().get(0));
                assertEquals(1, validated.getAudience().size());
                assertEquals(claimsSet.getExpirationTime(), validated.getExpirationTime());
                assertEquals(claimsSet.getIssueTime(), validated.getIssueTime());

                // Create an ID token with unspecified key ID
                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                // Validate again
                validated = v.validate(idToken, null);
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

                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey1.getKeyID()).build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(badKey));

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJWSException e) {
                        assertEquals("Signed JWT rejected: Invalid signature", e.getMessage());
                }

                // Sign ID token with RSA key with unexpected key ID
                idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("XXXXXXX").build(), claimsSet.toJWTClaimsSet());
                idToken.sign(new RSASSASigner(rsaKey1));

                try {
                        v.validate(idToken, null);
                        fail();
                } catch (BadJOSEException e) {
                        assertEquals("Signed JWT rejected: Another algorithm expected, or no matching key(s) found", e.getMessage());
                }
        }


}
