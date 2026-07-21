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

package com.nimbusds.oauth2.sdk.auth;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


class ClientAuthenticationMethodTest {


        @Test
        void constants() {

                assertEquals("client_secret_basic", ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue());
                assertEquals("client_secret_post", ClientAuthenticationMethod.CLIENT_SECRET_POST.getValue());
                assertEquals("client_secret_jwt", ClientAuthenticationMethod.CLIENT_SECRET_JWT.getValue());
                assertEquals("private_key_jwt", ClientAuthenticationMethod.PRIVATE_KEY_JWT.getValue());
                assertEquals("tls_client_auth", ClientAuthenticationMethod.TLS_CLIENT_AUTH.getValue());
                assertEquals("self_signed_tls_client_auth", ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH.getValue());
                assertEquals("request_object", ClientAuthenticationMethod.REQUEST_OBJECT.getValue());
                assertEquals("none", ClientAuthenticationMethod.NONE.getValue());
        }


        @Test
        void getDefault() {

                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                             ClientAuthenticationMethod.getDefault());
        }


        @Test
        void parse()
                throws Exception {

                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, ClientAuthenticationMethod.parse("client_secret_basic"));
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_POST, ClientAuthenticationMethod.parse("client_secret_post"));
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_JWT, ClientAuthenticationMethod.parse("client_secret_jwt"));
                assertEquals(ClientAuthenticationMethod.PRIVATE_KEY_JWT, ClientAuthenticationMethod.parse("private_key_jwt"));
                assertEquals(ClientAuthenticationMethod.TLS_CLIENT_AUTH, ClientAuthenticationMethod.parse("tls_client_auth"));
                assertEquals(ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH, ClientAuthenticationMethod.parse("self_signed_tls_client_auth"));
                assertEquals(ClientAuthenticationMethod.REQUEST_OBJECT, ClientAuthenticationMethod.parse("request_object"));
                assertEquals(ClientAuthenticationMethod.NONE, ClientAuthenticationMethod.parse("none"));
        }


        @Test
        void parseNull() {

                try {
                        ClientAuthenticationMethod.parse(null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal client authentication method: The value must not be null or blank", e.getMessage());
                }
        }


        @Test
        void parseEmptyValue() {

                try {
                        ClientAuthenticationMethod.parse("");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal client authentication method: The value must not be null or blank", e.getMessage());
                }
        }
}
