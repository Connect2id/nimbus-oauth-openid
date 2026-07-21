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

package com.nimbusds.oauth2.sdk;


import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.DirectEncrypter;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import org.junit.jupiter.api.Test;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the JWT bearer grant.
 */
class JWTBearerGrantTest {


        @Test
        void rejectUnsignedAssertion() {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                try {
                        new JWTBearerGrant(new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet));
                } catch (IllegalArgumentException e) {
                        assertEquals("The JWT assertion must not be in a unsigned state", e.getMessage());
                }
        }


        @Test
        void rejectUnencryptedAssertion() {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                try {
                        new JWTBearerGrant(new EncryptedJWT(new JWEHeader(JWEAlgorithm.RSA_OAEP, EncryptionMethod.A128CBC_HS256), claimsSet));
                } catch (IllegalArgumentException e) {
                        assertEquals("The JWT assertion must not be in a unencrypted state", e.getMessage());
                }
        }


        @Test
        void signedJWTConstructorAndParser()
                throws Exception {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                SignedJWT assertion = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet);

                assertion.sign(new MACSigner(new Secret().getValueBytes()));

                JWTBearerGrant grant = new JWTBearerGrant(assertion);

                assertEquals(GrantType.JWT_BEARER, grant.getType());
                assertEquals(assertion, grant.getJWTAssertion());
                assertEquals(assertion.serialize(), grant.getAssertion());

                Map<String, List<String>> params = grant.toParameters();
                assertEquals(GrantType.JWT_BEARER.getValue(), MultivaluedMapUtils.getFirstValue(params, "grant_type"));
                assertEquals(assertion.serialize(), MultivaluedMapUtils.getFirstValue(params, "assertion"));
                assertEquals(2, params.size());

                grant = JWTBearerGrant.parse(params);
                assertEquals(GrantType.JWT_BEARER, grant.getType());
                assertInstanceOf(SignedJWT.class, grant.getJWTAssertion());
                assertEquals(assertion.serialize(), grant.getAssertion());
        }


        @Test
        void encryptedJWTConstructorAndParser()
                throws Exception {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                EncryptedJWT assertion = new EncryptedJWT(new JWEHeader(JWEAlgorithm.DIR, EncryptionMethod.A128CBC_HS256), claimsSet);

                byte[] secret = new byte[32];
                new SecureRandom().nextBytes(secret);

                assertion.encrypt(new DirectEncrypter(secret));

                JWTBearerGrant grant = new JWTBearerGrant(assertion);

                assertEquals(GrantType.JWT_BEARER, grant.getType());
                assertEquals(assertion, grant.getJWTAssertion());
                assertEquals(assertion.serialize(), grant.getAssertion());

                Map<String, List<String>> params = grant.toParameters();
                assertEquals(GrantType.JWT_BEARER.getValue(), MultivaluedMapUtils.getFirstValue(params, "grant_type"));
                assertEquals(assertion.serialize(), MultivaluedMapUtils.getFirstValue(params, "assertion"));
                assertEquals(2, params.size());

                grant = JWTBearerGrant.parse(params);
                assertEquals(GrantType.JWT_BEARER, grant.getType());
                assertInstanceOf(EncryptedJWT.class, grant.getJWTAssertion());
                assertEquals(assertion.serialize(), grant.getAssertion());
        }


        @Test
        void parseInvalidGrantType()
                throws Exception {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                SignedJWT assertion = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claimsSet);
                assertion.sign(new MACSigner(new Secret().getValueBytes()));

                Map<String, List<String>> params = new HashMap<>();
                params.put("grant_type", Collections.singletonList("invalid-grant"));
                params.put("assertion", Collections.singletonList(assertion.serialize()));

                try {
                        JWTBearerGrant.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals(OAuth2Error.UNSUPPORTED_GRANT_TYPE.getCode(), e.getErrorObject().getCode());
                        assertEquals("Unsupported grant type: The grant_type must be urn:ietf:params:oauth:grant-type:jwt-bearer", e.getErrorObject().getDescription());
                }
        }


        @Test
        void parseMissingAssertion() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("grant_type", Collections.singletonList(GrantType.JWT_BEARER.getValue()));

                try {
                        JWTBearerGrant.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals(OAuth2Error.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                        assertEquals("Invalid request: Missing or empty assertion parameter", e.getErrorObject().getDescription());
                }
        }


        @Test
        void parseInvalidJWTAssertion() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("grant_type", Collections.singletonList(GrantType.JWT_BEARER.getValue()));
                params.put("assertion", Collections.singletonList("invalid-jwt"));

                try {
                        JWTBearerGrant.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals(OAuth2Error.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                        assertEquals("Invalid request: The assertion is not a JWT", e.getErrorObject().getDescription());
                }
        }


        @Test
        void parseRejectPlainJWT() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("grant_type", Collections.singletonList(GrantType.JWT_BEARER.getValue()));
                params.put("assertion", Collections.singletonList(new PlainJWT(new JWTClaimsSet.Builder().subject("alice").build()).serialize()));

                try {
                        JWTBearerGrant.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals(OAuth2Error.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                        assertEquals("Invalid request: The JWT assertion must not be unsecured (plain)", e.getErrorObject().getDescription());
                }
        }


        @Test
        void encryptedJWT()
                throws Exception {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                JWEHeader header = new JWEHeader(JWEAlgorithm.DIR, EncryptionMethod.A128GCM);

                EncryptedJWT jwt = new EncryptedJWT(header, claimsSet);

                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(128);
                SecretKey key = keyGen.generateKey();

                DirectEncrypter encrypter = new DirectEncrypter(key);
                encrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jwt.encrypt(encrypter);

                JWTBearerGrant jwtBearerGrant = new JWTBearerGrant(jwt);

                Map<String, List<String>> params = jwtBearerGrant.toParameters();

                jwtBearerGrant = JWTBearerGrant.parse(params);

                jwt = (EncryptedJWT)jwtBearerGrant.getJWTAssertion();
                assertNotNull(jwt);

                DirectDecrypter decrypter = new DirectDecrypter(key);
                decrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jwt.decrypt(decrypter);
                assertEquals("alice", jwt.getJWTClaimsSet().getSubject());
        }


        @Test
        void encryptedJWTAsJOSEObject()
                throws Exception {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                JWEHeader header = new JWEHeader(JWEAlgorithm.DIR, EncryptionMethod.A128GCM);

                EncryptedJWT jwt = new EncryptedJWT(header, claimsSet);

                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(128);
                SecretKey key = keyGen.generateKey();

                DirectEncrypter encrypter = new DirectEncrypter(key);
                encrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jwt.encrypt(encrypter);

                JWTBearerGrant jwtBearerGrant = new JWTBearerGrant(jwt);

                Map<String, List<String>> params = jwtBearerGrant.toParameters();

                jwtBearerGrant = JWTBearerGrant.parse(params);

                jwt = (EncryptedJWT)jwtBearerGrant.getJOSEAssertion();
                assertNotNull(jwt);

                DirectDecrypter decrypter = new DirectDecrypter(key);
                decrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jwt.decrypt(decrypter);
                assertEquals("alice", jwt.getJWTClaimsSet().getSubject());
        }


        @Test
        void nestedJWT()
                throws Exception {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                // Sign
                JWSHeader jwsHeader = new JWSHeader(JWSAlgorithm.HS256);
                SignedJWT jwt = new SignedJWT(jwsHeader, claimsSet);
                Secret secret = new Secret();
                jwt.sign(new MACSigner(secret.getValueBytes()));


                // Encrypt
                JWEHeader jweHeader = new JWEHeader.Builder(JWEAlgorithm.DIR, EncryptionMethod.A128GCM)
                        .contentType("JWT")
                        .build();

                JWEObject jweObject = new JWEObject(jweHeader, new Payload(jwt));

                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(128);
                SecretKey key = keyGen.generateKey();

                DirectEncrypter encrypter = new DirectEncrypter(key);
                encrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jweObject.encrypt(encrypter);

                JWTBearerGrant jwtBearerGrant = new JWTBearerGrant(jweObject);

                Map<String, List<String>> params = jwtBearerGrant.toParameters();

                jwtBearerGrant = JWTBearerGrant.parse(params);

                assertNull(jwtBearerGrant.getJWTAssertion());

                jweObject = (JWEObject)jwtBearerGrant.getJOSEAssertion();

                DirectDecrypter decrypter = new DirectDecrypter(key);
                decrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jweObject.decrypt(decrypter);

                jwt = jweObject.getPayload().toSignedJWT();

                assertTrue(jwt.verify(new MACVerifier(secret.getValueBytes())));

                assertEquals("alice", jwt.getJWTClaimsSet().getSubject());
        }


        @Test
        void nestedJWTCtyLowerCase()
                throws Exception {

                JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .build();

                // Sign
                JWSHeader jwsHeader = new JWSHeader(JWSAlgorithm.HS256);
                SignedJWT jwt = new SignedJWT(jwsHeader, claimsSet);
                Secret secret = new Secret();
                jwt.sign(new MACSigner(secret.getValueBytes()));


                // Encrypt
                JWEHeader jweHeader = new JWEHeader.Builder(JWEAlgorithm.DIR, EncryptionMethod.A128GCM)
                        .contentType("jwt")
                        .build();

                JWEObject jweObject = new JWEObject(jweHeader, new Payload(jwt));

                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(128);
                SecretKey key = keyGen.generateKey();

                DirectEncrypter encrypter = new DirectEncrypter(key);
                encrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jweObject.encrypt(encrypter);

                JWTBearerGrant jwtBearerGrant = new JWTBearerGrant(jweObject);

                Map<String, List<String>> params = jwtBearerGrant.toParameters();

                jwtBearerGrant = JWTBearerGrant.parse(params);

                assertNull(jwtBearerGrant.getJWTAssertion());

                jweObject = (JWEObject)jwtBearerGrant.getJOSEAssertion();

                DirectDecrypter decrypter = new DirectDecrypter(key);
                decrypter.getJCAContext().setContentEncryptionProvider(BouncyCastleProviderSingleton.getInstance());
                jweObject.decrypt(decrypter);

                jwt = jweObject.getPayload().toSignedJWT();

                assertTrue(jwt.verify(new MACVerifier(secret.getValueBytes())));

                assertEquals("alice", jwt.getJWTClaimsSet().getSubject());
        }
}
