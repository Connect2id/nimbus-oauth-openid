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

package com.nimbusds.oauth2.sdk.client;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.id.ClientID;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class ClientCredentialsParserTest {


        @Test
        void parseMinimal()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("client_id", "123");

                assertEquals(new ClientID("123"), ClientCredentialsParser.parseID(jsonObject));
                assertNull(ClientCredentialsParser.parseIDIssueDate(jsonObject));
                assertNull(ClientCredentialsParser.parseSecret(jsonObject));
                assertNull(ClientCredentialsParser.parseRegistrationURI(jsonObject));
                assertNull(ClientCredentialsParser.parseRegistrationAccessToken(jsonObject));
        }


        @Test
        void noIDParseException() {

                try {
                        ClientCredentialsParser.parseID(new JSONObject());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key client_id", e.getMessage());
                }
        }


        @Test
        void parseSecretWithNoExpiration()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("client_secret", "secret");

                Secret secret = ClientCredentialsParser.parseSecret(jsonObject);

                assertEquals("secret", secret.getValue());
                assertFalse(secret.expired());
        }


        @Test
        void parseSecretWithFutureExpiration()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("client_secret", "secret");
                Date futureDate = new Date(new Date().getTime() + 3600 * 1000L);
                jsonObject.put("client_secret_expires_at", futureDate.getTime() / 1000L);

                Secret secret = ClientCredentialsParser.parseSecret(jsonObject);
                assertEquals("secret", secret.getValue());
                assertFalse(secret.expired());
                assertEquals(futureDate.getTime() / 1000L, secret.getExpirationDate().getTime() / 1000L);
        }


        @Test
        void parseSecretWithPastExpiration()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("client_secret", "secret");
                Date pastDate = new Date(new Date().getTime() - 3600 * 1000L);
                jsonObject.put("client_secret_expires_at", pastDate.getTime() / 1000L);

                Secret secret = ClientCredentialsParser.parseSecret(jsonObject);
                assertEquals("secret", secret.getValue());
                assertTrue(secret.expired());
                assertEquals(pastDate.getTime() / 1000L, secret.getExpirationDate().getTime() / 1000L);
        }


        @Test
        void parseSecretWithZeroExpiration()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("client_secret", "secret");
                jsonObject.put("client_secret_expires_at", 0L);

                Secret secret = ClientCredentialsParser.parseSecret(jsonObject);
                assertEquals("secret", secret.getValue());
                assertFalse(secret.expired());
                assertNull(secret.getExpirationDate());
        }


        @Test
        void parseSecretWithNegativeExpiration()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("client_secret", "secret");
                jsonObject.put("client_secret_expires_at", -1L);

                Secret secret = ClientCredentialsParser.parseSecret(jsonObject);
                assertEquals("secret", secret.getValue());
                assertFalse(secret.expired());
                assertNull(secret.getExpirationDate());
        }


        @Test
        void parseRegistrationURI()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("registration_client_uri", "https://server.example.com/register/123");

                assertEquals("https://server.example.com/register/123",
                             ClientCredentialsParser.parseRegistrationURI(jsonObject).toString());
        }


        @Test
        void parseRegistrationAccessToken()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("registration_access_token", "reg-token-12345");

                assertEquals("reg-token-12345", ClientCredentialsParser.parseRegistrationAccessToken(jsonObject).getValue());
        }


        @Test
        void parseIDIssueDate()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                Date issueDate = new Date(1234567890000L);
                jsonObject.put("client_id_issued_at", issueDate.getTime() / 1000L);

                Date parsedDate = ClientCredentialsParser.parseIDIssueDate(jsonObject);
                assertEquals(issueDate.getTime() / 1000L, parsedDate.getTime() / 1000L);
        }


        @Test
        void parseComplete()
                throws Exception {

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("client_id", "client-456");
                jsonObject.put("client_secret", "top-secret");
                Date issueDate = new Date(1234567890000L);
                jsonObject.put("client_id_issued_at", issueDate.getTime() / 1000L);
                Date expirationDate = new Date(new Date().getTime() + 86400 * 1000L);
                jsonObject.put("client_secret_expires_at", expirationDate.getTime() / 1000L);
                jsonObject.put("registration_client_uri", "https://server.example.com/register/456");
                jsonObject.put("registration_access_token", "access-456");

                assertEquals(new ClientID("client-456"), ClientCredentialsParser.parseID(jsonObject));
                assertEquals(issueDate.getTime() / 1000L,
                             ClientCredentialsParser.parseIDIssueDate(jsonObject).getTime() / 1000L);

                Secret secret = ClientCredentialsParser.parseSecret(jsonObject);
                assertEquals("top-secret", secret.getValue());
                assertFalse(secret.expired());
                assertEquals(expirationDate.getTime() / 1000L, secret.getExpirationDate().getTime() / 1000L);

                assertEquals("https://server.example.com/register/456", ClientCredentialsParser.parseRegistrationURI(jsonObject).toString());
                assertEquals("access-456", ClientCredentialsParser.parseRegistrationAccessToken(jsonObject).getValue());
        }
}
