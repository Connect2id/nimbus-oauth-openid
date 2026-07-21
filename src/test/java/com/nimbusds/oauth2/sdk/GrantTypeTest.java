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

package com.nimbusds.oauth2.sdk;


import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class GrantTypeTest {


        @Test
        void constants() {

                assertEquals("authorization_code", GrantType.AUTHORIZATION_CODE.toString());
                assertEquals("implicit", GrantType.IMPLICIT.toString());
                assertEquals("refresh_token", GrantType.REFRESH_TOKEN.toString());
                assertEquals("password", GrantType.PASSWORD.toString());
                assertEquals("client_credentials", GrantType.CLIENT_CREDENTIALS.toString());
                assertEquals("urn:ietf:params:oauth:grant-type:jwt-bearer", GrantType.JWT_BEARER.toString());
                assertEquals("urn:ietf:params:oauth:grant-type:saml2-bearer", GrantType.SAML2_BEARER.toString());
                assertEquals("urn:ietf:params:oauth:grant-type:device_code", GrantType.DEVICE_CODE.toString());
                assertEquals("urn:openid:params:grant-type:ciba", GrantType.CIBA.toString());
                assertEquals("urn:ietf:params:oauth:grant-type:token-exchange", GrantType.TOKEN_EXCHANGE.toString());
        }


        @Test
        void shortNames() {

                assertEquals("code", GrantType.AUTHORIZATION_CODE.getShortName());
                assertEquals("implicit", GrantType.IMPLICIT.getShortName());
                assertEquals("refresh token", GrantType.REFRESH_TOKEN.getShortName());
                assertEquals("password", GrantType.PASSWORD.getShortName());
                assertEquals("client credentials", GrantType.CLIENT_CREDENTIALS.getShortName());
                assertEquals("JWT bearer", GrantType.JWT_BEARER.getShortName());
                assertEquals("SAML 2.0 bearer", GrantType.SAML2_BEARER.getShortName());
                assertEquals("device code", GrantType.DEVICE_CODE.getShortName());
                assertEquals("CIBA", GrantType.CIBA.getShortName());
                assertEquals("token exchange", GrantType.TOKEN_EXCHANGE.getShortName());
        }


        @Test
        void clientAuthRequirement() {

                assertFalse(GrantType.AUTHORIZATION_CODE.requiresClientAuthentication());
                assertFalse(GrantType.IMPLICIT.requiresClientAuthentication());
                assertFalse(GrantType.REFRESH_TOKEN.requiresClientAuthentication());
                assertFalse(GrantType.PASSWORD.requiresClientAuthentication());
                assertTrue(GrantType.CLIENT_CREDENTIALS.requiresClientAuthentication());
                assertFalse(GrantType.JWT_BEARER.requiresClientAuthentication());
                assertFalse(GrantType.SAML2_BEARER.requiresClientAuthentication());
                assertFalse(GrantType.DEVICE_CODE.requiresClientAuthentication());
                assertTrue(GrantType.CIBA.requiresClientAuthentication());
                assertFalse(GrantType.TOKEN_EXCHANGE.requiresClientAuthentication());
        }


        @Test
        void clientIDRequirement() {

                assertTrue(GrantType.AUTHORIZATION_CODE.requiresClientID());
                assertTrue(GrantType.IMPLICIT.requiresClientID());
                assertFalse(GrantType.REFRESH_TOKEN.requiresClientID());
                assertFalse(GrantType.PASSWORD.requiresClientID());
                assertTrue(GrantType.CLIENT_CREDENTIALS.requiresClientID());
                assertFalse(GrantType.JWT_BEARER.requiresClientID());
                assertFalse(GrantType.SAML2_BEARER.requiresClientID());
                assertTrue(GrantType.DEVICE_CODE.requiresClientID());
                assertTrue(GrantType.CIBA.requiresClientID());
                assertFalse(GrantType.TOKEN_EXCHANGE.requiresClientID());
        }


        @Test
        void scopeParameterRequirementInTokenRequests() {

                assertEquals(ParameterRequirement.NOT_ALLOWED, GrantType.AUTHORIZATION_CODE.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.NOT_ALLOWED, GrantType.IMPLICIT.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.OPTIONAL, GrantType.REFRESH_TOKEN.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.OPTIONAL, GrantType.PASSWORD.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.OPTIONAL, GrantType.CLIENT_CREDENTIALS.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.OPTIONAL, GrantType.JWT_BEARER.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.OPTIONAL, GrantType.SAML2_BEARER.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.NOT_ALLOWED, GrantType.DEVICE_CODE.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.NOT_ALLOWED, GrantType.CIBA.getScopeRequirementInTokenRequest());
                assertEquals(ParameterRequirement.OPTIONAL, GrantType.TOKEN_EXCHANGE.getScopeRequirementInTokenRequest());
        }


        @Test
        void requestParameters() {

                assertTrue(GrantType.AUTHORIZATION_CODE.getRequestParameterNames().contains("code"));
                assertTrue(GrantType.AUTHORIZATION_CODE.getRequestParameterNames().contains("redirect_uri"));
                assertTrue(GrantType.AUTHORIZATION_CODE.getRequestParameterNames().contains("code_verifier"));
                assertEquals(3, GrantType.AUTHORIZATION_CODE.getRequestParameterNames().size());

                assertTrue(GrantType.IMPLICIT.getRequestParameterNames().isEmpty());

                assertTrue(GrantType.PASSWORD.getRequestParameterNames().contains("username"));
                assertTrue(GrantType.PASSWORD.getRequestParameterNames().contains("password"));
                assertEquals(2, GrantType.PASSWORD.getRequestParameterNames().size());

                assertTrue(GrantType.CLIENT_CREDENTIALS.getRequestParameterNames().isEmpty());

                assertTrue(GrantType.JWT_BEARER.getRequestParameterNames().contains("assertion"));
                assertEquals(1, GrantType.JWT_BEARER.getRequestParameterNames().size());

                assertTrue(GrantType.SAML2_BEARER.getRequestParameterNames().contains("assertion"));
                assertEquals(1, GrantType.SAML2_BEARER.getRequestParameterNames().size());

                assertTrue(GrantType.DEVICE_CODE.getRequestParameterNames().contains("device_code"));
                assertEquals(1, GrantType.DEVICE_CODE.getRequestParameterNames().size());

                assertTrue(GrantType.CIBA.getRequestParameterNames().contains("auth_req_id"));
                assertEquals(1, GrantType.DEVICE_CODE.getRequestParameterNames().size());

                assertTrue(GrantType.TOKEN_EXCHANGE.getRequestParameterNames().contains("audience"));
                assertTrue(GrantType.TOKEN_EXCHANGE.getRequestParameterNames().contains("requested_token_type"));
                assertTrue(GrantType.TOKEN_EXCHANGE.getRequestParameterNames().contains("subject_token"));
                assertTrue(GrantType.TOKEN_EXCHANGE.getRequestParameterNames().contains("subject_token_type"));
                assertTrue(GrantType.TOKEN_EXCHANGE.getRequestParameterNames().contains("actor_token"));
                assertTrue(GrantType.TOKEN_EXCHANGE.getRequestParameterNames().contains("actor_token_type"));
                assertEquals(6, GrantType.TOKEN_EXCHANGE.getRequestParameterNames().size());
        }


        @Test
        void minimalConstructor() {

                GrantType grantType = new GrantType("custom");
                assertEquals("custom", grantType.getValue());
                assertFalse(grantType.requiresClientAuthentication());
                assertFalse(grantType.requiresClientID());
                assertEquals(ParameterRequirement.NOT_ALLOWED, grantType.getScopeRequirementInTokenRequest());
        }


        @Test
        void parseStandard()
                throws Exception {

                assertEquals(GrantType.AUTHORIZATION_CODE, GrantType.parse(GrantType.AUTHORIZATION_CODE.getValue()));
                assertEquals(GrantType.IMPLICIT, GrantType.parse(GrantType.IMPLICIT.getValue()));
                assertEquals(GrantType.REFRESH_TOKEN, GrantType.parse(GrantType.REFRESH_TOKEN.getValue()));
                assertEquals(GrantType.PASSWORD, GrantType.parse(GrantType.PASSWORD.getValue()));
                assertEquals(GrantType.CLIENT_CREDENTIALS, GrantType.parse(GrantType.CLIENT_CREDENTIALS.getValue()));
                assertEquals(GrantType.JWT_BEARER, GrantType.parse(GrantType.JWT_BEARER.getValue()));
                assertEquals(GrantType.SAML2_BEARER, GrantType.parse(GrantType.SAML2_BEARER.getValue()));
                assertEquals(GrantType.DEVICE_CODE, GrantType.parse(GrantType.DEVICE_CODE.getValue()));
                assertEquals(GrantType.CIBA, GrantType.parse(GrantType.CIBA.getValue()));
                assertEquals(GrantType.TOKEN_EXCHANGE, GrantType.parse(GrantType.TOKEN_EXCHANGE.getValue()));
        }


        @Test
        void parseCustomGrant()
                throws Exception {

                GrantType grantType = GrantType.parse("custom");

                assertEquals("custom", grantType.getValue());
                assertFalse(grantType.requiresClientAuthentication());
                assertFalse(grantType.requiresClientID());
                assertTrue(grantType.getRequestParameterNames().isEmpty());
        }


        @Test
        void parseNull() {

                try {
                        GrantType.parse(null);
                        fail();

                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void parseEmpty() {

                try {
                        GrantType.parse("");
                        fail();

                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void parseBlank() {

                try {
                        GrantType.parse(" ");
                        fail();

                } catch (ParseException e) {
                        // ok
                }
        }
}
