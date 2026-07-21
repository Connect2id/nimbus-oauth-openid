/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2024, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.utils;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


class RequestAuthenticationUtilsTest {


        private static final EntityID AUD = new EntityID("https://openid.sunet.se");


        private static final Subject SUB = new Subject("https://https://ntnu.andreas.labs.uninett.no/");


        private static final RSAKey CLIENT_JWK;


        private static final PrivateKeyJWT PRIVATE_KEY_JWT;


        static {
                try {
                        CLIENT_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .generate();
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }

                try {
                        PRIVATE_KEY_JWT = new PrivateKeyJWT(
                                new ClientID(SUB),
                                URI.create(AUD.getValue()),
                                JWSAlgorithm.RS256,
                                CLIENT_JWK.toPrivateKey(),
                                CLIENT_JWK.getKeyID(),
                                null);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void parsePrivateKeyJWTSuccess()
                throws Exception {

                Map<String, List<String>> formParams = new HashMap<>();
                formParams.put("client_assertion_type", Collections.singletonList("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));
                formParams.put("client_assertion", Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()));

                PrivateKeyJWT parsed = RequestAuthenticationUtils.parsePrivateKeyJWT(formParams);

                assertNotNull(parsed);
                assertEquals(PRIVATE_KEY_JWT.getClientAssertion().serialize(), parsed.getClientAssertion().serialize());
        }


        @Test
        void parsePrivateKeyJWTMissingClientAssertionType()
                throws Exception {

                Map<String, List<String>> formParams = new HashMap<>();
                formParams.put("client_assertion", Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()));

                assertNull(RequestAuthenticationUtils.parsePrivateKeyJWT(formParams));
        }


        @Test
        void parsePrivateKeyJWTWrongClientAssertionType()
                throws Exception {

                Map<String, List<String>> formParams = new HashMap<>();
                formParams.put("client_assertion_type", Collections.singletonList("invalid-type"));
                formParams.put("client_assertion", Collections.singletonList(PRIVATE_KEY_JWT.getClientAssertion().serialize()));

                assertNull(RequestAuthenticationUtils.parsePrivateKeyJWT(formParams));
        }


        @Test
        void parsePrivateKeyJWTMissingClientAssertion()
                throws Exception {

                Map<String, List<String>> formParams = new HashMap<>();
                formParams.put("client_assertion_type", Collections.singletonList("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));

                try {
                        RequestAuthenticationUtils.parsePrivateKeyJWT(formParams);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing client_assertion", e.getMessage());
                }
        }


        @Test
        void parsePrivateKeyJWTMalformedClientAssertion()
                throws Exception {

                Map<String, List<String>> formParms = new HashMap<>();
                formParms.put("client_assertion_type", Collections.singletonList("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));
                formParms.put("client_assertion", Collections.singletonList("invalid.jwt.token"));

                try {
                        RequestAuthenticationUtils.parsePrivateKeyJWT(formParms);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid client_assertion JWT: Invalid JWS header: Invalid JSON object", e.getMessage());
                }
        }

}