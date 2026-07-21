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


import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;


class ClientInformationResponseTest {


        private static ClientInformation createSampleClientInformation() {

                ClientID clientID = new ClientID();
                Date iat = new Date();
                ClientMetadata metadata = new ClientMetadata();
                metadata.setRedirectionURI(URI.create("https://example.com/cb"));
                metadata.applyDefaults();
                Secret secret = new Secret();
                return new ClientInformation(clientID, iat, metadata, secret);
        }


        @Test
        void lifeCycle201()
                throws Exception {

                ClientInformation clientInfo = createSampleClientInformation();

                ClientInformationResponse response = new ClientInformationResponse(clientInfo, true);

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(201, httpResponse.getStatusCode());

                assertEquals(clientInfo.toJSONObject(), httpResponse.getContentAsJSONObject());
        }


        @Test
        void lifeCycle200()
                throws Exception {

                ClientInformation clientInfo = createSampleClientInformation();

                ClientInformationResponse response = new ClientInformationResponse(clientInfo, false);

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());

                assertEquals(clientInfo.toJSONObject(), httpResponse.getContentAsJSONObject());
        }
}
