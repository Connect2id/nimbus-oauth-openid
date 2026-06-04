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

package com.nimbusds.openid.federation.sdk.trust;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.nimbusds.openid.federation.sdk.api.EntityConfigurationRequest;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import net.minidev.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static net.jadler.Jadler.*;
import static org.junit.Assert.*;


public class DefaultTrustChainRetrieverTest {

        private static final RSAKey TA_JWK;
        private static final JWKSet TA_JWK_SET;

        private static final RSAKey INT_JWK;
        private static final JWKSet INT_JWK_SET;

        private static final RSAKey LEAF_JWK;
        private static final JWKSet LEAF_JWK_SET;

        static {
                try {
                        TA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        TA_JWK_SET = new JWKSet(TA_JWK.toPublicJWK());

                        INT_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        INT_JWK_SET = new JWKSet(INT_JWK.toPublicJWK());

                        LEAF_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        LEAF_JWK_SET = new JWKSet(LEAF_JWK.toPublicJWK());

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }

        public static EntityConfiguration createAnchorEC(final int port) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityID entityID = new EntityID("http://localhost:" + port + "/ta");

                EntityConfigurationClaimsSet ecClaimsSet = new EntityConfigurationClaimsSet(
                        entityID,
                        iat,
                        exp,
                        TA_JWK_SET.toPublicJWKSet()
                );

                FederationEntityMetadata taMetadata = new FederationEntityMetadata();
                taMetadata.setFetchEndpointURI(URI.create(entityID + "/api/fetch"));
                ecClaimsSet.setMetadata(EntityType.FEDERATION_ENTITY, taMetadata.toJSONObject());

                try {
                        return EntityConfiguration.sign(ecClaimsSet, TA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public static EntityConfiguration createIntermediateEC(final int port) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityID entityID = new EntityID("http://localhost:" + port + "/int");

                EntityConfigurationClaimsSet ecClaimsSet = new EntityConfigurationClaimsSet(
                        entityID,
                        iat,
                        exp,
                        INT_JWK_SET.toPublicJWKSet()
                );

                FederationEntityMetadata taMetadata = new FederationEntityMetadata();
                taMetadata.setFetchEndpointURI(URI.create(entityID + "/api/fetch"));
                ecClaimsSet.setMetadata(EntityType.FEDERATION_ENTITY, taMetadata.toJSONObject());

                ecClaimsSet.setAuthorityHints(Collections.singletonList(new EntityID("http://localhost:" + port + "/ta")));

                try {
                        return EntityConfiguration.sign(ecClaimsSet, INT_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public static EntityConfiguration createLeafEC(final int port, final String superior) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityID entityID = new EntityID("http://localhost:" + port + "/leaf");

                EntityConfigurationClaimsSet ecClaimsSet = new EntityConfigurationClaimsSet(
                        entityID,
                        iat,
                        exp,
                        LEAF_JWK_SET.toPublicJWKSet()
                );

                ecClaimsSet.setAuthorityHints(Collections.singletonList(new EntityID("http://localhost:" + port + "/" + superior)));

                JSONObject aiAgentMetadata = new JSONObject();
                aiAgentMetadata.put("llm", "frontier-1.0");
                ecClaimsSet.setMetadata(AI_AGENT_TYPE, aiAgentMetadata);

                try {
                        return EntityConfiguration.sign(ecClaimsSet, LEAF_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public static SubordinateStatement createSSForIntermediate(final int port) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                Issuer iss = new Issuer("http://localhost:" + port + "/ta");
                Subject sub = new Subject("http://localhost:" + port + "/int");


                SubordinateStatementClaimsSet ssClaimsSet = new SubordinateStatementClaimsSet(
                        iss,
                        sub,
                        iat,
                        exp,
                        INT_JWK_SET.toPublicJWKSet()
                );

                try {
                        return SubordinateStatement.sign(ssClaimsSet, TA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public static SubordinateStatement createSSForLeaf(final int port, final String superior, final RSAKey signingJWK) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                Issuer iss = new Issuer("http://localhost:" + port + "/" + superior);
                Subject sub = new Subject("http://localhost:" + port + "/leaf");


                SubordinateStatementClaimsSet ssClaimsSet = new SubordinateStatementClaimsSet(
                        iss,
                        sub,
                        iat,
                        exp,
                        LEAF_JWK_SET.toPublicJWKSet()
                );

                try {
                        return SubordinateStatement.sign(ssClaimsSet, signingJWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        static final EntityType AI_AGENT_TYPE = new EntityType("ai_agent");


        static class AIAgentMetadataValidator implements EntityMetadataValidator {

                @Override
                public EntityType getType() {
                        return AI_AGENT_TYPE;
                }

                @Override
                public void validate(final EntityID entityID, final JSONObject metadata)
                        throws InvalidEntityMetadataException {

                        if (metadata.get("llm") == null) {
                                throw new InvalidEntityMetadataException("Missing ll field in ai_agent metadata");
                        }
                }
        }


        @Before
        public void setUp() {
                initJadler();
        }


        @After
        public void tearDown() {
                closeJadler();
        }


        @Test
        public void testBasicConstructor() {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                assertEquals(Constraints.NONE, retriever.getConstraints());
                assertTrue(retriever.getCollectedExceptions().isEmpty());
        }


        @Test
        public void testConstructorWithConstraints() {

                int maxPathLength = 3;
                Constraints constraints = new Constraints(maxPathLength);

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever(),
                        constraints
                );

                assertEquals(constraints, retriever.getConstraints());
                assertTrue(retriever.getCollectedExceptions().isEmpty());
        }


        @Test
        public void testRetrieveByEntityID()
                throws Exception {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                EntityID taEntityID = new EntityID("http://localhost:" + port() + "/ta");
                EntityID leafEntityID = new EntityID("http://localhost:" + port() + "/leaf");

                EntityConfiguration leafEC = createLeafEC(port(), "ta");
                EntityConfiguration taEC = createAnchorEC(port());
                SubordinateStatement taAboutLeafSS = createSSForLeaf(port(), "ta", TA_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/leaf" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(leafEC.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(taEC.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta/api/fetch")
                        .havingQueryStringEqualTo("sub=" + URLEncoder.encode(leafEntityID.toString(), StandardCharsets.UTF_8.toString()))
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(taAboutLeafSS.getSignedJWT().serialize());

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, new AIAgentMetadataValidator(), Collections.singleton(taEntityID));
                assertEquals(1, trustChainSet.size());

                assertTrue(retriever.getCollectedExceptions().isEmpty());

                TrustChain trustChain = trustChainSet.getShortest();

                EntityConfiguration trustChainSubjectEC = trustChain.getSubjectEntityConfiguration();
                assertEquals(trustChainSubjectEC.getSignedJWT().serialize(), leafEC.getSignedJWT().serialize());

                assertEquals(1, trustChain.getSubordinateStatements().size());
                assertEquals(taAboutLeafSS.getSignedJWT().serialize(), trustChain.getSubordinateStatements().get(0).getSignedJWT().serialize());

                EntityConfiguration trustChainAnchorEC = trustChain.getTrustAnchorConfiguration();
                assertEquals(trustChainAnchorEC.getSignedJWT().serialize(), taEC.getSignedJWT().serialize());
        }


        @Test
        public void testRetrieveByEntityID_oneIntermediate()
                throws Exception {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                EntityID taEntityID = new EntityID("http://localhost:" + port() + "/ta");
                EntityID intEntityID = new EntityID("http://localhost:" + port() + "/int");
                EntityID leafEntityID = new EntityID("http://localhost:" + port() + "/leaf");

                EntityConfiguration leafEC = createLeafEC(port(), "int");
                EntityConfiguration intEC = createIntermediateEC(port());
                SubordinateStatement intAboutLeafSS = createSSForLeaf(port(), "int", INT_JWK);
                EntityConfiguration taEC = createAnchorEC(port());
                SubordinateStatement taAboutIntermediateSS = createSSForIntermediate(port());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/leaf" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(leafEC.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/int" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(intEC.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/int/api/fetch")
                        .havingQueryStringEqualTo("sub=" + URLEncoder.encode(leafEntityID.toString(), StandardCharsets.UTF_8.toString()))
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(intAboutLeafSS.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(taEC.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta/api/fetch")
                        .havingQueryStringEqualTo("sub=" + URLEncoder.encode(intEntityID.toString(), StandardCharsets.UTF_8.toString()))
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(taAboutIntermediateSS.getSignedJWT().serialize());


                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, new AIAgentMetadataValidator(), Collections.singleton(taEntityID));

                assertEquals(1, trustChainSet.size());

                assertTrue(retriever.getCollectedExceptions().isEmpty());

                TrustChain trustChain = trustChainSet.getShortest();

                EntityConfiguration trustChainSubjectEC = trustChain.getSubjectEntityConfiguration();
                assertEquals(trustChainSubjectEC.getSignedJWT().serialize(), leafEC.getSignedJWT().serialize());

                assertEquals(2, trustChain.getSubordinateStatements().size());
                assertEquals(intAboutLeafSS.getSignedJWT().serialize(), trustChain.getSubordinateStatements().get(0).getSignedJWT().serialize());
                assertEquals(taAboutIntermediateSS.getSignedJWT().serialize(), trustChain.getSubordinateStatements().get(1).getSignedJWT().serialize());

                EntityConfiguration trustChainAnchorEC = trustChain.getTrustAnchorConfiguration();
                assertEquals(trustChainAnchorEC.getSignedJWT().serialize(), taEC.getSignedJWT().serialize());
        }


        @Test
        public void testRetrieveByEntityConfiguration()
                throws Exception {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                EntityID taEntityID = new EntityID("http://localhost:" + port() + "/ta");

                EntityConfiguration leafEC = createLeafEC(port(), "ta");
                EntityConfiguration taEC = createAnchorEC(port());
                SubordinateStatement taAboutLeafSS = createSSForLeaf(port(), "ta", TA_JWK);

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(taEC.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta/api/fetch")
                        .havingQueryStringEqualTo("sub=" + URLEncoder.encode(leafEC.getClaimsSet().getSubjectEntityID().toString(), StandardCharsets.UTF_8.toString()))
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(taAboutLeafSS.getSignedJWT().serialize());


                TrustChainSet trustChainSet = retriever.retrieve(leafEC, Collections.singleton(taEntityID));
                assertEquals(1, trustChainSet.size());

                assertTrue(retriever.getCollectedExceptions().isEmpty());

                TrustChain trustChain = trustChainSet.getShortest();

                EntityConfiguration trustChainSubjectEC = trustChain.getSubjectEntityConfiguration();
                assertEquals(trustChainSubjectEC.getSignedJWT().serialize(), leafEC.getSignedJWT().serialize());

                assertEquals(1, trustChain.getSubordinateStatements().size());
                SubordinateStatement trustChainSS_1 = trustChain.getSubordinateStatements().get(0);
                assertEquals(trustChainSS_1.getSignedJWT().serialize(), taAboutLeafSS.getSignedJWT().serialize());

                EntityConfiguration trustChainAnchorEC = trustChain.getTrustAnchorConfiguration();
                assertEquals(trustChainAnchorEC.getSignedJWT().serialize(), taEC.getSignedJWT().serialize());
        }


        @Test
        public void testRetrieveByEntityID_leafECNotReachable()
                throws InvalidEntityMetadataException {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                int invalidPort = port() - 1;
                EntityID taEntityID = new EntityID("http://localhost:" + invalidPort + "/ta");
                EntityID leafEntityID = new EntityID("http://localhost:" + invalidPort + "/leaf");

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, new AIAgentMetadataValidator(), Collections.singleton(taEntityID));
                assertTrue(trustChainSet.isEmpty());

                List<Throwable> exceptions = retriever.getCollectedExceptions();
                assertEquals(1, exceptions.size());

                assertEquals(
                        "Couldn't fetch entity configuration for " + leafEntityID + "/.well-known/openid-federation: Connection refused",
                        exceptions.get(0).getMessage()
                );
        }


        @Test
        public void testRetrieveByEntityID_leafECReturns404()
                throws Exception {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                EntityID taEntityID = new EntityID("http://localhost:" + port() + "/ta");
                EntityID leafEntityID = new EntityID("http://localhost:" + port() + "/leaf");

                EntityConfiguration leafEC = createLeafEC(port(), "ta");

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(leafEC.getSignedJWT().serialize());

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, new AIAgentMetadataValidator(), Collections.singleton(taEntityID));
                assertTrue(trustChainSet.isEmpty());

                List<Throwable> exceptions = retriever.getCollectedExceptions();
                assertEquals(1, exceptions.size());

                assertEquals(
                        "Entity configuration error response from http://localhost:" + port() + "/leaf/.well-known/openid-federation: 404",
                        exceptions.get(0).getMessage()
                );
        }


        @Test
        public void testRetrieveByEntityID_taECReturns404()
                throws Exception {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                EntityID taEntityID = new EntityID("http://localhost:" + port() + "/ta");
                EntityID leafEntityID = new EntityID("http://localhost:" + port() + "/leaf");

                EntityConfiguration leafEC = createLeafEC(port(), "ta");

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/leaf" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(leafEC.getSignedJWT().serialize());

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, new AIAgentMetadataValidator(), Collections.singleton(taEntityID));
                assertTrue(trustChainSet.isEmpty());

                List<Throwable> exceptions = retriever.getCollectedExceptions();
                assertEquals(1, exceptions.size());

                assertEquals(
                        "Couldn't fetch entity configuration from " + taEntityID + ": Entity configuration error response from " + taEntityID + "/.well-known/openid-federation: 404",
                        exceptions.get(0).getMessage()
                );
        }


        @Test
        public void testRetrieveByEntityID_taFetchEndpointReturns404()
                throws Exception {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                EntityID taEntityID = new EntityID("http://localhost:" + port() + "/ta");
                EntityID leafEntityID = new EntityID("http://localhost:" + port() + "/leaf");

                EntityConfiguration leafEC = createLeafEC(port(), "ta");
                EntityConfiguration taEC = createAnchorEC(port());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/leaf" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(leafEC.getSignedJWT().serialize());

                onRequest()
                        .havingMethodEqualTo("GET")
                        .havingPathEqualTo("/ta" + EntityConfigurationRequest.OPENID_FEDERATION_ENTITY_WELL_KNOWN_PATH)
                        .respond()
                        .withStatus(200)
                        .withContentType(EntityStatement.CONTENT_TYPE.toString())
                        .withBody(taEC.getSignedJWT().serialize());

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, new AIAgentMetadataValidator(), Collections.singleton(taEntityID));
                assertTrue(trustChainSet.isEmpty());

                assertEquals(1, retriever.getCollectedExceptions().size());

                assertEquals(
                        "Couldn't fetch subordinate statement from http://localhost:" + port() + "/ta/api/fetch: Subordinate statement error response from http://localhost:" + port() + "/ta/api/fetch: 404",
                        retriever.getCollectedExceptions().get(0).getMessage()
                );
        }


        @Test
        public void testRetrieveByEntityID_illegalTrustAnchorsSet()
                throws InvalidEntityMetadataException {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                try {
                        retriever.retrieve(new EntityID("https://example.com"), new AIAgentMetadataValidator(), null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }

                try {
                        retriever.retrieve(new EntityID("https://example.com"), new AIAgentMetadataValidator(), Collections.emptySet());
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }
        }


        @Test
        public void testRetrieveByEntityConfiguration_illegalTrustAnchorsSet()
                throws InvalidEntityMetadataException {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                try {
                        retriever.retrieve(new EntityID("https://example.com"), new AIAgentMetadataValidator(), null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }

                try {
                        retriever.retrieve(new EntityID("https://example.com"), new AIAgentMetadataValidator(), Collections.emptySet());
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }
        }
}