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


import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


/**
 * Tests the client credentials grant.
 */
class ClientCredentialsGrantTest {


        @Test
        void constructor() {

                ClientCredentialsGrant grant = new ClientCredentialsGrant();
                assertEquals(GrantType.CLIENT_CREDENTIALS, grant.getType());

                Map<String, List<String>> params = grant.toParameters();
                assertEquals("client_credentials", MultivaluedMapUtils.getFirstValue(params, "grant_type"));
                assertEquals(1, params.size());
        }


        @Test
        void parse()
                throws Exception {

                Map<String, List<String>> params = new HashMap<>();
                params.put("grant_type", Collections.singletonList("client_credentials"));

                ClientCredentialsGrant grant = ClientCredentialsGrant.parse(params);
                assertEquals(GrantType.CLIENT_CREDENTIALS, grant.getType());
        }


        @Test
        void parseMissingGrantType() {

                try {
                        ClientCredentialsGrant.parse(new HashMap<>());
                        fail();
                } catch (ParseException e) {
                        assertEquals(OAuth2Error.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                        assertEquals("Invalid request: Missing grant_type parameter", e.getErrorObject().getDescription());
                }
        }


        @Test
        void parseInvalidGrantType() {

                Map<String, List<String>> params = new HashMap<>();
                params.put("grant_type", Collections.singletonList("invalid-grant"));

                try {
                        ClientCredentialsGrant.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals(OAuth2Error.UNSUPPORTED_GRANT_TYPE.getCode(), e.getErrorObject().getCode());
                        assertEquals("Unsupported grant type: The grant_type must be client_credentials", e.getErrorObject().getDescription());
                }
        }
}
