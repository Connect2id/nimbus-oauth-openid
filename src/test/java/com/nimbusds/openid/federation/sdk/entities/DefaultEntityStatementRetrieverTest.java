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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.http.ApacheHTTPClient;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.api.EntityConfigurationRequest;
import com.nimbusds.openid.federation.sdk.api.FederationAPIError;
import org.hamcrest.BaseMatcher;
import org.hamcrest.Description;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static net.jadler.Jadler.*;
import static org.junit.jupiter.api.Assertions.*;


class DefaultEntityStatementRetrieverTest {


        private static final RSAKey OP_JWK;


        private static final JWKSet OP_JWK_SET;


        private static final RSAKey INTERMEDIATE_JWK;


        private static final JWKSet INTERMEDIATE_JWK_SET;


        static {
                try {
                        OP_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        OP_JWK_SET = new JWKSet(OP_JWK.toPublicJWK());

                        INTERMEDIATE_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        INTERMEDIATE_JWK_SET = new JWKSet(INTERMEDIATE_JWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static OIDCProviderMetadata createOPMetadata(final Issuer issuer) {

                OIDCProviderMetadata opMetadata = new OIDCProviderMetadata(
                        issuer,
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create(issuer + "/jwks.json"));
                opMetadata.setAuthorizationEndpointURI(URI.create(issuer + "/login"));
                opMetadata.setTokenEndpointURI(URI.create(issuer + "/token"));
                opMetadata.setFederationRegistrationEndpointURI(URI.create(issuer + "/clients/federation"));
                opMetadata.applyDefaults();
                return opMetadata;
        }


        private static EntityStatementClaimsSet createOPStatementClaimsSet(final Issuer issuer,
                                                                           final Issuer opIssuer) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                Subject subject = new Subject(opIssuer.getValue());

                if (subject.getValue().equals(issuer.getValue())) {
                        EntityConfigurationClaimsSet ecClaims = new EntityConfigurationClaimsSet(new EntityID(opIssuer.getValue()), iat, exp, OP_JWK_SET);
                        ecClaims.setAuthorityHints(Collections.singletonList(new EntityID("https://some-org.example.com")));
                        ecClaims.setMetadata(EntityType.OPENID_PROVIDER, createOPMetadata(opIssuer).toJSONObject());
                        return ecClaims;
                }

                return new SubordinateStatementClaimsSet(issuer, subject, iat, exp, OP_JWK_SET);
        }


        @BeforeEach
        void setUp() {
                initJadler();
        }


        @AfterEach
        void tearDown() {
                closeJadler();
        }


        @Test
        void defaultConstructor() {

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();
                assertEquals(DefaultEntityStatementRetriever.DEFAULT_HTTP_CONNECT_TIMEOUT_MS, retriever.getHTTPConnectTimeout());
                assertEquals(DefaultEntityStatementRetriever.DEFAULT_HTTP_READ_TIMEOUT_MS, retriever.getHTTPReadTimeout());
        }


        @Test
        void customHTTPTimeouts() {

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever(5_000, 10_000);

                assertEquals(5_000, retriever.getHTTPConnectTimeout());
                assertEquals(10_000, retriever.getHTTPReadTimeout());
        }


        @Test
        void fetchEntityConfiguration()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                EntityConfigurationClaimsSet claimsSet = (EntityConfigurationClaimsSet)createOPStatementClaimsSet(issuer, issuer);
                EntityConfiguration entityStatement = EntityConfiguration.sign(claimsSet, OP_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo(EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(entityStatement.getSignedJWT().serialize());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                EntityConfiguration out = retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));

                out.verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertEquals(entityStatement.getClaimsSet().toJWTClaimsSet().getClaims(), out.getClaimsSet().toJWTClaimsSet().getClaims());
        }


        @Test
        void fetchEntityConfigurationPathInIssuer()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port() + "/op");

                EntityConfigurationClaimsSet claimsSet = (EntityConfigurationClaimsSet)createOPStatementClaimsSet(issuer, issuer);
                EntityConfiguration entityStatement = EntityConfiguration.sign(claimsSet, OP_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/op" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(entityStatement.getSignedJWT().serialize());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                EntityConfiguration out = retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));

                out.verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertEquals(entityStatement.getClaimsSet().toJWTClaimsSet().getClaims(), out.getClaimsSet().toJWTClaimsSet().getClaims());
        }


        @Test
        void fetchEntityConfigurationWithCustomHTTPClient()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                EntityConfigurationClaimsSet claimsSet = (EntityConfigurationClaimsSet)createOPStatementClaimsSet(issuer, issuer);
                EntityConfiguration entityStatement = EntityConfiguration.sign(claimsSet, OP_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo(EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(entityStatement.getSignedJWT().serialize());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever(new ApacheHTTPClient());

                EntityConfiguration out = retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));

                out.verifySignature(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertEquals(entityStatement.getClaimsSet().toJWTClaimsSet().getClaims(), out.getClaimsSet().toJWTClaimsSet().getClaims());
        }


        @Test
        void fetchEntityConfigurationWithCustomHTTPClientRejectNull() {
                assertThrows(NullPointerException.class, ()->{

                        new DefaultEntityStatementRetriever(null);
                });
        }


        @Test
        void fetchEntityConfigurationError404NoPathInEntityID() {

                Issuer issuer = new Issuer("http://localhost:" + port());

                final AtomicInteger numInvocations = new AtomicInteger();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo(EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .that(new BaseMatcher<Object>() {
                                @Override
                                public void describeTo(Description description) {

                                }


                                @Override
                                public boolean matches(Object o) {
                                        numInvocations.incrementAndGet();
                                        return true;
                                }
                        })
                        .respond()
                        .withStatus(404);

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();
                try {
                        retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals("Entity configuration error response from " + issuer + "/.well-known/openid-federation: 404", e.getMessage());
                }

                assertEquals(1, numInvocations.get(), "One HTTP GET with no path, postfix / infix strategy doesn't matter");
        }


        @Test
        void fetchEntityConfigurationError404MustNotTriggerInfixStrategy() {

                Issuer issuer = new Issuer("http://localhost:" + port() + "/rp");

                final AtomicInteger numPostfixInvocations = new AtomicInteger();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/rp" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .that(new BaseMatcher<Object>() {
                                @Override
                                public void describeTo(Description description) {

                                }


                                @Override
                                public boolean matches(Object o) {
                                        numPostfixInvocations.incrementAndGet();
                                        return true;
                                }
                        })
                        .respond()
                        .withStatus(404);

                final AtomicInteger numInfixInvocations = new AtomicInteger();

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo(EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH + "/rp")
                        .that(new BaseMatcher<Object>() {
                                @Override
                                public void describeTo(Description description) {

                                }


                                @Override
                                public boolean matches(Object o) {
                                        numInfixInvocations.incrementAndGet();
                                        return true;
                                }
                        })
                        .respond()
                        .withStatus(404);

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();
                try {
                        retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals("Entity configuration error response from http://localhost:" + port() + "/rp/.well-known/openid-federation: 404", e.getMessage());
                }

                assertEquals(1, numPostfixInvocations.get());
                assertEquals(0, numInfixInvocations.get());
        }


        @Test
        void fetchEntityConfigurationErrorSubjectMismatch()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());
                Issuer otherIssuer = new Issuer("https://other.example.com");

                EntityConfigurationClaimsSet claimsSet = (EntityConfigurationClaimsSet)createOPStatementClaimsSet(
                        otherIssuer, otherIssuer);
                EntityConfiguration entityStatement = EntityConfiguration.sign(claimsSet, OP_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo(EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(entityStatement.getSignedJWT().serialize());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals("Entity configuration subject does not match expected target", e.getMessage());
                }
        }


        @Test
        void fetchEntityConfigurationErrorInvalidContentType()
                throws Exception {

                Issuer issuer = new Issuer("http://localhost:" + port());

                EntityConfigurationClaimsSet claimsSet = (EntityConfigurationClaimsSet)createOPStatementClaimsSet(issuer, issuer);

                try {
                        EntityConfiguration entityStatement = EntityConfiguration.sign(claimsSet, OP_JWK);

                        onRequest()
                                .havingMethodEqualTo("GET")
                                .havingPathEqualTo(EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                                .respond()
                                .withStatus(200)
                                .withContentType("text/plain")
                                .withBody(entityStatement.getSignedJWT().serialize());

                        DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                        retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals(
                                "Invalid entity configuration response from " + issuer + "/.well-known/openid-federation: " +
                                        "The HTTP Content-Type header must be application/entity-statement+jwt, received text/plain",
                                e.getMessage()
                        );
                }
        }


        @Test
        void fetchEntityConfigurationErrorInvalidJWT() {

                Issuer issuer = new Issuer("http://localhost:" + port());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo(EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody("invalid.jwt.token");

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals(
                                "Invalid entity configuration response from " + issuer + "/.well-known/openid-federation: Invalid unsecured/JWS/JWE header: Invalid JSON object",
                                e.getMessage()
                        );
                }
        }


        @Test
        void fetchEntityConfigurationErrorConnectionRefused() {

                int invalidPort = port() - 1;
                Issuer issuer = new Issuer("http://localhost:" + invalidPort);

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchEntityConfiguration(new EntityID(issuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals(
                                "Couldn't fetch entity configuration for " + issuer + "/.well-known/openid-federation: Connection refused",
                                e.getMessage()
                        );
                }
        }


        @Test
        void fetchSubordinateStatementFromIntermediateAboutOP()
                throws Exception {

                final Issuer issuer = new Issuer("http://localhost:" + port());

                final Issuer opIssuer = new Issuer("https://op.c2id.com");
                SubordinateStatementClaimsSet claimsSet = (SubordinateStatementClaimsSet)createOPStatementClaimsSet(issuer, opIssuer);
                SubordinateStatement intermediateStatementAboutOP = SubordinateStatement.sign(claimsSet, INTERMEDIATE_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/federation")
                        .havingQueryString(new BaseMatcher<String>() {
                                @Override
                                public boolean matches(Object o) {
                                        Map<String, List<String>> params = URLUtils.parseParameters(o.toString());
                                        return params.get("sub").equals(Collections.singletonList(opIssuer.getValue()));
                                }


                                @Override
                                public void describeTo(Description description) {
                                }
                        })
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(intermediateStatementAboutOP.getSignedJWT().serialize());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                SubordinateStatement out = retriever.fetchSubordinateStatement(
                        new EntityID(issuer.getValue()),
                        ()->URI.create(issuer + "/federation"),
                        new EntityID(opIssuer.getValue()));

                out.verifySignature(INTERMEDIATE_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertEquals(intermediateStatementAboutOP.getClaimsSet().toJWTClaimsSet().getClaims(), out.getClaimsSet().toJWTClaimsSet().getClaims());
        }


        @Test
        void fetchSubordinateStatementErrorIssuerMismatch()
                throws Exception {

                final Issuer issuer = new Issuer("http://localhost:" + port());
                final Issuer wrongIssuer = new Issuer("https://wrong.example.com");
                final Issuer opIssuer = new Issuer("https://op.c2id.com");

                SubordinateStatementClaimsSet claimsSet = (SubordinateStatementClaimsSet)createOPStatementClaimsSet(
                        issuer, opIssuer);
                SubordinateStatement intermediateStatementAboutOP = SubordinateStatement.sign(claimsSet, INTERMEDIATE_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/federation")
                        .havingQueryString(new BaseMatcher<String>() {
                                @Override
                                public boolean matches(Object o) {
                                        Map<String, List<String>> params = URLUtils.parseParameters(o.toString());
                                        return params.get("sub").equals(Collections.singletonList(opIssuer.getValue()));
                                }


                                @Override
                                public void describeTo(Description description) {
                                }
                        })
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(intermediateStatementAboutOP.getSignedJWT().serialize());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchSubordinateStatement(
                                new EntityID(wrongIssuer.getValue()),
                                ()->URI.create(issuer + "/federation"),
                                new EntityID(opIssuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals("Subordinate statement issuer does not match expected issuer", e.getMessage());
                }
        }


        @Test
        void fetchSubordinateStatementErrorFetchEndpointNotResolved()
                throws Exception {

                final Issuer issuer = new Issuer("http://localhost:" + port());
                final Issuer opIssuer = new Issuer("https://op.c2id.com");

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchSubordinateStatement(
                                new EntityID(issuer.getValue()),
                                ()->null, // endpoint not resolved
                                new EntityID(opIssuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals("Couldn't resolve fetch endpoint", e.getMessage());
                }
        }


        @Test
        void fetchSubordinateStatementErrorSubjectMismatch()
                throws Exception {

                final Issuer issuer = new Issuer("http://localhost:" + port());
                final Issuer opIssuer = new Issuer("https://op.c2id.com");
                final Issuer wrongSubject = new Issuer("https://wrong-subject.example.com");

                SubordinateStatementClaimsSet claimsSet = (SubordinateStatementClaimsSet)createOPStatementClaimsSet(
                        issuer, opIssuer);
                SubordinateStatement intermediateStatementAboutOP = SubordinateStatement.sign(claimsSet, INTERMEDIATE_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/federation")
                        .havingQueryString(new BaseMatcher<String>() {
                                @Override
                                public boolean matches(Object o) {
                                        Map<String, List<String>> params = URLUtils.parseParameters(o.toString());
                                        return params.get("sub").equals(Collections.singletonList(wrongSubject.getValue()));
                                }


                                @Override
                                public void describeTo(Description description) {
                                }
                        })
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(intermediateStatementAboutOP.getSignedJWT().serialize());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchSubordinateStatement(
                                new EntityID(issuer.getValue()),
                                ()->URI.create(issuer + "/federation"),
                                new EntityID(wrongSubject.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals("Subordinate statement subject does not match expected subject", e.getMessage());
                }
        }


        @Test
        void fetchSubordinateStatementErrorInvalidSubject() {

                final Issuer issuer = new Issuer("http://localhost:" + port());
                final Issuer opIssuer = new Issuer("https://op.c2id.com");

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/federation")
                        .havingQueryString(new BaseMatcher<String>() {
                                @Override
                                public boolean matches(Object o) {
                                        Map<String, List<String>> params = URLUtils.parseParameters(o.toString());
                                        return params.get("sub").equals(Collections.singletonList(opIssuer.getValue()));
                                }


                                @Override
                                public void describeTo(Description description) {
                                }
                        })
                        .respond()
                        .withStatus(400)
                        .withContentType("application/json")
                        .withBody(new FederationAPIError("invalid_subject", "Invalid subject").toJSONObject().toJSONString());

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchSubordinateStatement(
                                new EntityID(issuer.getValue()),
                                ()->URI.create(issuer + "/federation"),
                                new EntityID(opIssuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals("Subordinate statement error response from " + issuer + "/federation: 400 invalid_subject", e.getMessage());
                }
        }


        @Test
        void fetchSubordinateStatementErrorInvalidContentType()
                throws Exception {

                final Issuer issuer = new Issuer("http://localhost:" + port());
                final Issuer opIssuer = new Issuer("https://op.c2id.com");

                try {
                        SubordinateStatementClaimsSet claimsSet = (SubordinateStatementClaimsSet)createOPStatementClaimsSet(issuer, opIssuer);
                        SubordinateStatement intermediateStatementAboutOP = SubordinateStatement.sign(claimsSet, INTERMEDIATE_JWK);

                        onRequest()
                                .havingMethodEqualTo("GET")
                                .havingPathEqualTo("/federation")
                                .havingQueryString(new BaseMatcher<String>() {
                                        @Override
                                        public boolean matches(Object o) {
                                                Map<String, List<String>> params = URLUtils.parseParameters(o.toString());
                                                return params.get("sub").equals(Collections.singletonList(opIssuer.getValue()));
                                        }


                                        @Override
                                        public void describeTo(Description description) {
                                        }
                                })
                                .respond()
                                .withStatus(200)
                                .withContentType("text/plain")
                                .withBody(intermediateStatementAboutOP.getSignedJWT().serialize());

                        DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                        retriever.fetchSubordinateStatement(
                                new EntityID(issuer.getValue()),
                                ()->URI.create(issuer + "/federation"),
                                new EntityID(opIssuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals(
                                "Invalid subordinate statement response from " + issuer + "/federation: The HTTP Content-Type header must be application/entity-statement+jwt, received text/plain",
                                e.getMessage()
                        );
                }
        }


        @Test
        void fetchSubordinateStatementErrorInvalidJWT() {

                final Issuer issuer = new Issuer("http://localhost:" + port());
                final Issuer opIssuer = new Issuer("https://op.c2id.com");

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/federation")
                        .havingQueryString(new BaseMatcher<String>() {
                                @Override
                                public boolean matches(Object o) {
                                        Map<String, List<String>> params = URLUtils.parseParameters(o.toString());
                                        return params.get("sub").equals(Collections.singletonList(opIssuer.getValue()));
                                }


                                @Override
                                public void describeTo(Description description) {
                                }
                        })
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody("invalid.jwt.token");

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchSubordinateStatement(
                                new EntityID(issuer.getValue()),
                                ()->URI.create(issuer + "/federation"),
                                new EntityID(opIssuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals(
                                "Invalid subordinate statement response from " + issuer + "/federation: Invalid unsecured/JWS/JWE header: Invalid JSON object",
                                e.getMessage()
                        );
                }
        }


        @Test
        void fetchSubordinateStatementErrorConnectionRefused() {

                int invalidPort = port() - 1;
                final Issuer issuer = new Issuer("http://localhost:" + invalidPort);
                final Issuer opIssuer = new Issuer("https://op.c2id.com");

                DefaultEntityStatementRetriever retriever = new DefaultEntityStatementRetriever();

                try {
                        retriever.fetchSubordinateStatement(
                                new EntityID(issuer.getValue()),
                                ()->URI.create(issuer + "/federation"),
                                new EntityID(opIssuer.getValue()));
                        fail();
                } catch (IOException e) {
                        assertEquals(
                                "Couldn't fetch subordinate statement from " + issuer + "/federation: Connection refused",
                                e.getMessage()
                        );
                }
        }
}
