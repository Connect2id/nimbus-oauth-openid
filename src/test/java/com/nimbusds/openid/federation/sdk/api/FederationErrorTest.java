/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;


class FederationErrorTest {


        @Test
        void reusedFromOAuth2Error() {

                assertSame(OAuth2Error.INVALID_REQUEST, FederationError.INVALID_REQUEST);
                assertSame(OAuth2Error.INVALID_CLIENT, FederationError.INVALID_CLIENT);
                assertSame(OAuth2Error.UNSUPPORTED_PARAMETER, FederationError.UNSUPPORTED_PARAMETER);
                assertSame(OAuth2Error.SERVER_ERROR, FederationError.SERVER_ERROR);
                assertSame(OAuth2Error.TEMPORARILY_UNAVAILABLE, FederationError.TEMPORARILY_UNAVAILABLE);
        }


        @Test
        void constants() {

                assertEquals("invalid_issuer", FederationError.INVALID_ISSUER.getCode());
                assertEquals("The endpoint cannot serve the requested issuer", FederationError.INVALID_ISSUER.getDescription());
                assertNull(FederationError.INVALID_ISSUER.getURI());
                assertEquals(HTTPResponse.SC_NOT_FOUND, FederationError.INVALID_ISSUER.getHTTPStatusCode());

                assertEquals("invalid_subject", FederationError.INVALID_SUBJECT.getCode());
                assertEquals("The endpoint cannot serve the requested subject", FederationError.INVALID_SUBJECT.getDescription());
                assertNull(FederationError.INVALID_SUBJECT.getURI());
                assertEquals(HTTPResponse.SC_NOT_FOUND, FederationError.INVALID_SUBJECT.getHTTPStatusCode());

                assertEquals("invalid_trust_anchor", FederationError.INVALID_TRUST_ANCHOR.getCode());
                assertEquals("The trust anchor cannot be found or used", FederationError.INVALID_TRUST_ANCHOR.getDescription());
                assertNull(FederationError.INVALID_TRUST_ANCHOR.getURI());
                assertEquals(HTTPResponse.SC_NOT_FOUND, FederationError.INVALID_TRUST_ANCHOR.getHTTPStatusCode());

                assertEquals("invalid_trust_chain", FederationError.INVALID_TRUST_CHAIN.getCode());
                assertEquals("The trust chain cannot be validated", FederationError.INVALID_TRUST_CHAIN.getDescription());
                assertNull(FederationError.INVALID_TRUST_CHAIN.getURI());
                assertEquals(HTTPResponse.SC_BAD_REQUEST, FederationError.INVALID_TRUST_CHAIN.getHTTPStatusCode());

                assertEquals("invalid_metadata", FederationError.INVALID_METADATA.getCode());
                assertEquals("Metadata or metadata policy values are invalid or conflict", FederationError.INVALID_METADATA.getDescription());
                assertNull(FederationError.INVALID_METADATA.getURI());
                assertEquals(HTTPResponse.SC_BAD_REQUEST, FederationError.INVALID_METADATA.getHTTPStatusCode());

                assertEquals("not_found", FederationError.NOT_FOUND.getCode());
                assertEquals("The requested entity identifier cannot be found", FederationError.NOT_FOUND.getDescription());
                assertNull(FederationError.NOT_FOUND.getURI());
                assertEquals(HTTPResponse.SC_NOT_FOUND, FederationError.NOT_FOUND.getHTTPStatusCode());

                assertEquals("page_not_found", FederationError.PAGE_NOT_FOUND.getCode());
                assertEquals("The requested page is not found", FederationError.PAGE_NOT_FOUND.getDescription());
                assertNull(FederationError.PAGE_NOT_FOUND.getURI());
                assertEquals(HTTPResponse.SC_NOT_FOUND, FederationError.PAGE_NOT_FOUND.getHTTPStatusCode());
        }
}
