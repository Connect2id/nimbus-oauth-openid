/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026 Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk.util;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


public class JWTUtilsTest {


        private static final RSAKey RSA_SIG_KEY;
        private static final RSAKey RSA_ENC_KEY;
        private static final SignedJWT SIGNED_JWT;

        static {
                try {
                        RSA_SIG_KEY = new RSAKeyGenerator(2048)
                                .keyID("sig")
                                .generate();

                        RSA_ENC_KEY = new RSAKeyGenerator(2048)
                                .keyID("enc")
                                .generate();

                        SIGNED_JWT = new SignedJWT(
                                new JWSHeader.Builder(JWSAlgorithm.RS256)
                                        .keyID(RSA_SIG_KEY.getKeyID())
                                        .build(),
                                new JWTClaimsSet.Builder()
                                        .subject("alice")
                                        .build()
                        );
                        SIGNED_JWT.sign(new RSASSASigner(RSA_SIG_KEY));

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        public void ensureContentTypeForNestedJWT_pass()
                throws JOSEException, BadJWTException {

                // Upper case, lower case
                for (String cty: Arrays.asList("JWT", "jwt")) {
                        JWEObject nestedJWT = new JWEObject(
                                new JWEHeader.Builder(
                                        JWEAlgorithm.RSA1_5,
                                        EncryptionMethod.A128CBC_HS256)
                                        .keyID(RSA_ENC_KEY.getKeyID())
                                        .contentType(cty) // cty header to check
                                        .build(),
                                new Payload(SIGNED_JWT)
                        );
                        nestedJWT.encrypt(new RSAEncrypter(RSA_ENC_KEY));

                        JWTUtils.ensureContentTypeForNestedJWT(nestedJWT);
                }
        }


        @Test
        public void ensureContentTypeForNestedJWT_fail()
                throws JOSEException {

                // Upper case, lower case
                for (String cty: Arrays.asList("abc", "id_token", "", null)) {
                        JWEObject nestedJWT = new JWEObject(
                                new JWEHeader.Builder(
                                        JWEAlgorithm.RSA1_5,
                                        EncryptionMethod.A128CBC_HS256)
                                        .keyID(RSA_ENC_KEY.getKeyID())
                                        .contentType(cty) // no cty header
                                        .build(),
                                new Payload(SIGNED_JWT)
                        );
                        nestedJWT.encrypt(new RSAEncrypter(RSA_ENC_KEY));

                        try {
                                JWTUtils.ensureContentTypeForNestedJWT(nestedJWT);
                                fail();
                        } catch (BadJWTException e) {
                                assertEquals(
                                        "The JWE cty (content type) header of a nested encrypted JWT must be JWT",
                                        e.getMessage()
                                );
                        }
                }
        }
}