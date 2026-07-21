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

package com.nimbusds.oauth2.sdk.auth;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.ClientID;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


class UtilsTest {


        @Test
        void ensureSameClientIDSingleCandidate()
                throws Exception {

                ClientID clientID = new ClientID("client-123");
                ClientSecretPost auth = new ClientSecretPost(clientID, new Secret("secret"));

                ClientID result = Utils.ensureSameClientID(Collections.<ClientAuthentication>singletonList(auth));
                assertEquals(clientID, result);
        }


        @Test
        void ensureSameClientIDTwoCandidatesSameID()
                throws Exception {

                ClientID clientID = new ClientID("client-123");
                ClientSecretPost authPost = new ClientSecretPost(clientID, new Secret("secret"));
                ClientSecretBasic authBasic = new ClientSecretBasic(clientID, new Secret("secret"));

                List<ClientAuthentication> candidates = Arrays.asList(authPost, authBasic);

                ClientID result = Utils.ensureSameClientID(candidates);
                assertEquals(clientID, result);
        }


        @Test
        void ensureSameClientIDMultipleCandidatesSameID()
                throws Exception {

                ClientID clientID = new ClientID("client-xyz");
                ClientSecretPost auth1 = new ClientSecretPost(clientID, new Secret("s1"));
                ClientSecretBasic auth2 = new ClientSecretBasic(clientID, new Secret("s2"));
                ClientSecretPost auth3 = new ClientSecretPost(clientID, new Secret("s3"));

                List<ClientAuthentication> candidates = Arrays.asList(auth1, auth2, auth3);

                ClientID result = Utils.ensureSameClientID(candidates);
                assertEquals(clientID, result);
        }


        @Test
        void ensureSameClientIDTwoCandidatesDifferentID() {

                ClientID clientID1 = new ClientID("client-aaa");
                ClientID clientID2 = new ClientID("client-bbb");
                ClientSecretPost auth1 = new ClientSecretPost(clientID1, new Secret("s1"));
                ClientSecretBasic auth2 = new ClientSecretBasic(clientID2, new Secret("s2"));

                List<ClientAuthentication> candidates = Arrays.asList(auth1, auth2);

                try {
                        Utils.ensureSameClientID(candidates);
                        fail();
                } catch (ParseException e) {
                        assertEquals(
                                "The client authentication methods have different client_id values",
                                e.getMessage()
                        );
                }
        }


        @Test
        void ensureSameClientIDThreeCandidatesThirdDiffers() {

                ClientID clientID = new ClientID("client-same");
                ClientID differentID = new ClientID("client-different");
                ClientSecretPost auth1 = new ClientSecretPost(clientID, new Secret("s1"));
                ClientSecretBasic auth2 = new ClientSecretBasic(clientID, new Secret("s2"));
                ClientSecretPost auth3 = new ClientSecretPost(differentID, new Secret("s3"));

                List<ClientAuthentication> candidates = Arrays.asList(auth1, auth2, auth3);

                try {
                        Utils.ensureSameClientID(candidates);
                        fail();
                } catch (ParseException e) {
                        assertEquals(
                                "The client authentication methods have different client_id values",
                                e.getMessage()
                        );
                }
        }


        @Test
        void ensureSameClientIDTwoCandidatesEqualButDistinctIDInstances()
                throws Exception {

                // Two distinct ClientID objects with the same value
                ClientSecretPost auth1 = new ClientSecretPost(new ClientID("client-123"), new Secret("s1"));
                ClientSecretBasic auth2 = new ClientSecretBasic(new ClientID("client-123"), new Secret("s2"));

                List<ClientAuthentication> candidates = Arrays.asList(auth1, auth2);

                ClientID result = Utils.ensureSameClientID(candidates);
                assertEquals(new ClientID("client-123"), result);
        }
}