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

package com.nimbusds.openid.federation.sdk.registration;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class ExplicitClientRegistrationStatementRequestTest {


        private static final EntityID ANCHOR_ID = new EntityID("https://federation.example.com");


        private static final RSAKey ANCHOR_JWK;


        private static final FederationEntityMetadata ANCHOR_METADATA;


        private static final RSAKey RP_JWK;


        private static final JWKSet RP_JWK_SET;


        private static final Date NOW = DateUtils.nowWithSecondsPrecision();


        private static final Date IAT = NOW;


        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW) + 60 * 60);


        static {
                try {
                        // Trust anchor
                        ANCHOR_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();

                        ANCHOR_METADATA = new FederationEntityMetadata();
                        ANCHOR_METADATA.setFetchEndpointURI(URI.create(ANCHOR_ID + "/api/fetch"));

                        // Leaf RP
                        RP_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        RP_JWK_SET = new JWKSet(RP_JWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static EntityConfigurationClaimsSet createRPEntityConfigurationClaimsSet() {

                Subject sub = new Subject("https://rp.example.com");
                List<EntityID> authorityHints = Collections.singletonList(new EntityID("https://ta.example.com"));

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(new EntityID(sub), IAT, EXP, RP_JWK_SET);

                OIDCClientMetadata rpMetadata = new OIDCClientMetadata();
                rpMetadata.setRedirectionURI(URI.create("https://rp.example.com/callback"));
                rpMetadata.setClientRegistrationTypes(Collections.singletonList(ClientRegistrationType.EXPLICIT));
                rpMetadata.applyDefaults();

                claimsSet.setMetadata(EntityType.OPENID_RELYING_PARTY, rpMetadata.toJSONObject());
                claimsSet.setAuthorityHints(authorityHints);
                return claimsSet;
        }


        private static SubordinateStatementClaimsSet createRPSubordinateStatementClaimsSet() {

                Issuer iss = new Issuer("https://ta.example.com");
                Subject sub = new Subject("https://rp.example.com");

                return new SubordinateStatementClaimsSet(iss, sub, IAT, EXP, RP_JWK_SET);
        }


        @Test
        void lifeCycleWithEC()
                throws Exception {

                EntityConfigurationClaimsSet ecClaims = createRPEntityConfigurationClaimsSet();
                EntityConfiguration ec = EntityConfiguration.sign(ecClaims, RP_JWK);

                URI endpoint = URI.create("https://c2id.com/federation/clients");

                ExplicitClientRegistrationRequest request = new ExplicitClientRegistrationRequest(endpoint, ec);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(ec, request.getEntityConfiguration());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpoint, httpRequest.getURI());
                assertEquals(endpoint.toURL(), httpRequest.getURL());
                assertEquals(EntityConfiguration.CONTENT_TYPE, httpRequest.getEntityContentType());
                assertEquals(ec.getSignedJWT().serialize(), httpRequest.getBody());

                request = ExplicitClientRegistrationRequest.parse(httpRequest);
                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(ec.getSignedJWT().serialize(), request.getEntityConfiguration().getSignedJWT().getParsedString());
        }


        @Test
        void lifeCycleWithTrustChain()
                throws Exception {

                EntityConfigurationClaimsSet ecClaims = createRPEntityConfigurationClaimsSet();
                EntityConfiguration ec = EntityConfiguration.sign(ecClaims, RP_JWK);

                SubordinateStatementClaimsSet ssClaims = createRPSubordinateStatementClaimsSet();
                SubordinateStatement ss = SubordinateStatement.sign(ssClaims, ANCHOR_JWK);

                TrustChain trustChain = new TrustChain(ec, Collections.singletonList(ss));

                URI endpoint = URI.create("https://c2id.com/federation/clients");

                ExplicitClientRegistrationRequest request = new ExplicitClientRegistrationRequest(endpoint, trustChain);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(trustChain, request.getTrustChain());
                assertNull(request.getEntityConfiguration());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpoint, httpRequest.getURI());
                assertEquals(endpoint.toURL(), httpRequest.getURL());
                assertEquals(TrustChain.CONTENT_TYPE, httpRequest.getEntityContentType());
                assertEquals(trustChain.toSerializedJWTs(), httpRequest.getBodyAsJSONArray());

                request = ExplicitClientRegistrationRequest.parse(httpRequest);
                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(trustChain.toSerializedJWTs(), request.getTrustChain().toSerializedJWTs());
                assertNull(request.getEntityConfiguration());
        }


        @Test
        void parseMethodNotPOST()
                throws Exception {

                try {
                        ExplicitClientRegistrationRequest.parse(new HTTPRequest(HTTPRequest.Method.GET, URI.create("https://c2id.com/federation/clients").toURL()));
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be POST", e.getMessage());
                }
        }


        @Test
        void parseContentTypeHeaderMissing()
                throws Exception {

                EntityConfigurationClaimsSet claimsSet = createRPEntityConfigurationClaimsSet();
                EntityConfiguration entityStatement = EntityConfiguration.sign(claimsSet, RP_JWK);

                URI endpoint = URI.create("https://c2id.com/federation/clients");

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, endpoint.toURL());
                httpRequest.setBody(entityStatement.getSignedJWT().serialize());

                try {
                        ExplicitClientRegistrationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing HTTP Content-Type header", e.getMessage());
                }
        }


        @Test
        void parseWithECInvalidContentTypeHeader()
                throws Exception {

                EntityConfigurationClaimsSet claimsSet = createRPEntityConfigurationClaimsSet();
                EntityConfiguration entityStatement = EntityConfiguration.sign(claimsSet, RP_JWK);

                URI endpoint = URI.create("https://c2id.com/federation/clients");

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, endpoint.toURL());
                httpRequest.setEntityContentType(ContentType.APPLICATION_JWT);
                httpRequest.setBody(entityStatement.getSignedJWT().serialize());

                try {
                        ExplicitClientRegistrationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/entity-statement+jwt or application/trust-chain+json", e.getMessage());
                }
        }


        @Test
        void parseWithECInvalidSignedJWT()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/federation/clients");

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, endpoint.toURL());
                httpRequest.setEntityContentType(EntityConfiguration.CONTENT_TYPE);
                httpRequest.setBody("not-a-jwt");

                try {
                        ExplicitClientRegistrationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWT serialization: Missing dot delimiter(s)", e.getMessage());
                }
        }
}
