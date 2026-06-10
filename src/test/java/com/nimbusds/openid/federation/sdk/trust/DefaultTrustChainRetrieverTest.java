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

package com.nimbusds.openid.federation.sdk.trust;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.api.EntityConfigurationRequest;
import com.nimbusds.openid.federation.sdk.entities.*;
import net.minidev.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static net.jadler.Jadler.*;
import static org.junit.Assert.*;


public class DefaultTrustChainRetrieverTest {

        private static final RSAKey TA_JWK;
        private static final JWKSet TA_JWK_SET;

        private static final RSAKey INT_JWK;
        private static final JWKSet INT_JWK_SET;

        private static final RSAKey LEAF_JWK;
        private static final JWKSet LEAF_JWK_SET;

        static final EntityType AI_AGENT_TYPE = new EntityType("ai_agent");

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


        @Before
        public void setUp() {
                initJadler();
        }


        @After
        public void tearDown() {
                closeJadler();
        }


        @Test
        public void testInitWithTrustAnchor_retrieveByEntityID()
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

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(taEntityID), TrustChainResolveSettings.DEFAULT);

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, AI_AGENT_TYPE);
                System.out.println(retriever.getCollectedExceptions());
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
        public void testInitWithTrustAnchor_retrieveByEntityID_oneIntermediate()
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


                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(taEntityID), TrustChainResolveSettings.DEFAULT);

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, AI_AGENT_TYPE);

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
        public void testInitWithTrustAnchor_retrieveByEntityConfiguration()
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


                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(taEntityID), TrustChainResolveSettings.DEFAULT);

                TrustChainSet trustChainSet = retriever.retrieve(leafEC);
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
        public void testInitWithTrustAnchor_RetrieveByEntityID_leafECNotReachable()
                throws Exception {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                int invalidPort = port() - 1;
                EntityID taEntityID = new EntityID("http://localhost:" + invalidPort + "/ta");
                EntityID leafEntityID = new EntityID("http://localhost:" + invalidPort + "/leaf");

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(taEntityID), TrustChainResolveSettings.DEFAULT);

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, AI_AGENT_TYPE);
                assertTrue(trustChainSet.isEmpty());

                List<Throwable> exceptions = retriever.getCollectedExceptions();
                assertEquals(1, exceptions.size());

                assertEquals(
                        "Couldn't fetch entity configuration for " + leafEntityID + "/.well-known/openid-federation: Connection refused",
                        exceptions.get(0).getMessage()
                );
        }


        @Test
        public void testInitWithTrustAnchor_retrieveByEntityID_leafECReturns404()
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

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(taEntityID), TrustChainResolveSettings.DEFAULT);

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, AI_AGENT_TYPE);
                assertTrue(trustChainSet.isEmpty());

                List<Throwable> exceptions = retriever.getCollectedExceptions();
                assertEquals(1, exceptions.size());

                assertEquals(
                        "Entity configuration error response from http://localhost:" + port() + "/leaf/.well-known/openid-federation: 404",
                        exceptions.get(0).getMessage()
                );
        }


        @Test
        public void testInitWithTrustAnchor_retrieveByEntityID_taECReturns404()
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

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(taEntityID), TrustChainResolveSettings.DEFAULT);

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, AI_AGENT_TYPE);
                assertTrue(trustChainSet.isEmpty());

                List<Throwable> exceptions = retriever.getCollectedExceptions();
                assertEquals(1, exceptions.size());

                assertEquals(
                        "Couldn't fetch entity configuration from " + taEntityID + ": Entity configuration error response from " + taEntityID + "/.well-known/openid-federation: 404",
                        exceptions.get(0).getMessage()
                );
        }


        @Test
        public void testInitWithTrustAnchor_retrieveByEntityID_taFetchEndpointReturns404()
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

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(taEntityID), TrustChainResolveSettings.DEFAULT);

                TrustChainSet trustChainSet = retriever.retrieve(leafEntityID, AI_AGENT_TYPE);
                assertTrue(trustChainSet.isEmpty());

                assertEquals(1, retriever.getCollectedExceptions().size());

                assertEquals(
                        "Couldn't fetch subordinate statement from http://localhost:" + port() + "/ta/api/fetch: Subordinate statement error response from http://localhost:" + port() + "/ta/api/fetch: 404",
                        retriever.getCollectedExceptions().get(0).getMessage()
                );
        }


        @Test
        public void testInitWithTrustAnchor_illegalTrustAnchorsSet() {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

                try {
                        retriever.initWithTrustAnchorEntityIDs(Collections.emptySet(), TrustChainResolveSettings.DEFAULT);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }
        }


        @Test
        public void testInitWithTrustAnchorEC_retrieveByEntityConfiguration_illegalTrustAnchorsSet() {

                DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
                        new DefaultEntityStatementRetriever()
                );

		try {
			retriever.initWithTrustAnchorEntityConfigurations(Collections.emptySet(), TrustChainResolveSettings.DEFAULT);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchor entity configurations must not be empty", e.getMessage());
		}
	}


	// ------------------------------------------------------------------
	// authority_hints loop detection (OpenID Federation 1.0, section 10.1)
	// and multiple / branching chains.
	//
	// These use an in-memory EntityStatementRetriever (same style as the
	// TrustChainResolver_* tests) since it's far easier to build cyclic
	// and branching graphs than with the Jadler HTTP stub.
	// ------------------------------------------------------------------

	private static EntityConfiguration mockEC(final EntityID entityID,
						  final List<EntityID> authorityHints,
						  final boolean withFetchEndpoint) {

		return mockEC(entityID, authorityHints, null, withFetchEndpoint);
	}


	private static EntityConfiguration mockEC(final EntityID entityID,
						  final List<EntityID> authorityHints,
						  final List<EntityID> trustAnchorHints,
						  final boolean withFetchEndpoint) {

		long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
		EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
			entityID,
			DateUtils.fromSecondsSinceEpoch(nowTS),
			DateUtils.fromSecondsSinceEpoch(nowTS + 60),
			LEAF_JWK_SET.toPublicJWKSet()
		);

		if (withFetchEndpoint) {
			FederationEntityMetadata metadata = new FederationEntityMetadata();
			metadata.setFetchEndpointURI(URI.create(entityID.getValue() + "/fetch"));
			claims.setMetadata(EntityType.FEDERATION_ENTITY, metadata.toJSONObject());
		}

		if (authorityHints != null) {
			claims.setAuthorityHints(authorityHints);
		}

		if (trustAnchorHints != null) {
			claims.setTrustAnchorHints(trustAnchorHints);
		}

		try {
			return EntityConfiguration.sign(claims, LEAF_JWK);
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}
	}


	private static SubordinateStatement mockSS(final EntityID issuer, final EntityID subject) {

		long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
		// The signer key (LEAF_JWK) must not be present in the statement
		// jwks, so use a different key set for the subordinate's keys; the
		// retriever does not verify signatures here.
		SubordinateStatementClaimsSet claims = new SubordinateStatementClaimsSet(
			new Issuer(issuer.getValue()),
			new Subject(subject.getValue()),
			DateUtils.fromSecondsSinceEpoch(nowTS),
			DateUtils.fromSecondsSinceEpoch(nowTS + 60),
			TA_JWK_SET.toPublicJWKSet()
		);

		try {
			return SubordinateStatement.sign(claims, LEAF_JWK);
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}
	}


	private static final class MapStatementRetriever implements EntityStatementRetriever {

		private final Map<EntityID, EntityConfiguration> configs = new HashMap<>();

		private final Map<String, SubordinateStatement> statements = new HashMap<>();


		MapStatementRetriever putEC(final EntityConfiguration ec) {
			configs.put(ec.getClaimsSet().getSubjectEntityID(), ec);
			return this;
		}


		MapStatementRetriever putSS(final EntityID authority, final SubordinateStatement ss) {
			statements.put(authority.getValue() + "/fetch|" + ss.getClaimsSet().getSubject().getValue(), ss);
			return this;
		}


		@Override
		public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
			EntityConfiguration ec = configs.get(target);
			if (ec == null) {
				throw new ResolveException("Unknown entity: " + target);
			}
			return ec;
		}


		@Override
		public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
			SubordinateStatement ss = statements.get(fetchEndpoint + "|" + subject.getValue());
			if (ss == null) {
				throw new ResolveException("No subordinate statement at " + fetchEndpoint + " about " + subject);
			}
			return ss;
		}
	}


	private static final EntityID LEAF_ID = new EntityID("https://leaf.example.com");
	private static final EntityID A_ID = new EntityID("https://a.example.com");
	private static final EntityID B_ID = new EntityID("https://b.example.com");
	private static final EntityID ANCHOR_ID = new EntityID("https://anchor.example.com");
	private static final EntityID OTHER_ANCHOR_ID = new EntityID("https://other-anchor.example.com");

	private static final TrustChainResolveSettings FOLLOW_TA_HINTS =
		new TrustChainResolveSettings(
			TrustChainResolveSettings.DEFAULT_MAX_PATH_LENGTH,
			TrustChainResolveSettings.DEFAULT_MAX_AUTHORITY_HINTS,
			true);


	@Test
	public void testRetrieve_loop_selfReference() {

		// leaf -> leaf
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(LEAF_ID), false);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(new MapStatementRetriever());
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Loop detected in authority_hints at " + LEAF_ID, retriever.getCollectedExceptions().get(0).getMessage());
	}


	@Test
	public void testRetrieve_loop_directCycle_noAnchor() {

		// leaf -> A -> leaf  (no anchor reachable)
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(A_ID), false);
		EntityConfiguration aEC = mockEC(A_ID, Collections.singletonList(LEAF_ID), true);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(aEC)
			.putSS(A_ID, mockSS(A_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Loop detected in authority_hints at " + LEAF_ID, retriever.getCollectedExceptions().get(0).getMessage());
	}


	@Test
	public void testRetrieve_loop_intermediateCycle_noAnchor() {

		// leaf -> A -> B -> A  (no anchor reachable)
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(A_ID), false);
		EntityConfiguration aEC = mockEC(A_ID, Collections.singletonList(B_ID), true);
		EntityConfiguration bEC = mockEC(B_ID, Collections.singletonList(A_ID), true);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(aEC)
			.putEC(bEC)
			.putSS(A_ID, mockSS(A_ID, LEAF_ID))
			.putSS(B_ID, mockSS(B_ID, A_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Loop detected in authority_hints at " + A_ID, retriever.getCollectedExceptions().get(0).getMessage());
	}


	@Test
	public void testRetrieve_loop_cycleWithValidExit() {

		// leaf -> A,  A -> B + anchor,  B -> A (loop),  anchor terminates.
		// The looping B branch is dropped; the anchor branch yields one chain.
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(A_ID), false);
		EntityConfiguration aEC = mockEC(A_ID, Arrays.asList(B_ID, ANCHOR_ID), true);
		EntityConfiguration bEC = mockEC(B_ID, Collections.singletonList(A_ID), true);
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(aEC)
			.putEC(bEC)
			.putEC(anchorEC)
			.putSS(A_ID, mockSS(A_ID, LEAF_ID))
			.putSS(B_ID, mockSS(B_ID, A_ID))
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());

		TrustChain chain = trustChains.getShortest();
		assertEquals(leafEC, chain.getSubjectEntityConfiguration());
		assertEquals(2, chain.getSubordinateStatements().size());
		assertEquals(anchorEC, chain.getTrustAnchorConfiguration());

		// The looping branch must still have been reported
		boolean loopReported = false;
		for (Throwable t : retriever.getCollectedExceptions()) {
			if (("Loop detected in authority_hints at " + A_ID).equals(t.getMessage())) {
				loopReported = true;
			}
		}
		assertTrue("Expected a reported loop at " + A_ID, loopReported);
	}


	@Test
	public void testRetrieve_diamond_twoChains() {

		// leaf -> A,B ; A -> anchor ; B -> anchor : two distinct chains.
		EntityConfiguration leafEC = mockEC(LEAF_ID, Arrays.asList(A_ID, B_ID), false);
		EntityConfiguration aEC = mockEC(A_ID, Collections.singletonList(ANCHOR_ID), true);
		EntityConfiguration bEC = mockEC(B_ID, Collections.singletonList(ANCHOR_ID), true);
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(aEC)
			.putEC(bEC)
			.putEC(anchorEC)
			.putSS(A_ID, mockSS(A_ID, LEAF_ID))
			.putSS(B_ID, mockSS(B_ID, LEAF_ID))
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID))
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, B_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(2, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());

		for (TrustChain chain : trustChains) {
			assertEquals(leafEC, chain.getSubjectEntityConfiguration());
			assertEquals(2, chain.getSubordinateStatements().size());
			assertEquals(anchorEC, chain.getTrustAnchorConfiguration());
		}
	}


	// ------------------------------------------------------------------
	// initWithTrustAnchorEntityConfigurations (EC-init mode).
	// ------------------------------------------------------------------

	@Test
	public void testRetrieve_ecInit_leafToAnchor_oneChain() {

		// leaf -> anchor, trust anchor provided as an entity configuration.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());

		TrustChain chain = trustChains.getShortest();
		assertEquals(leafEC, chain.getSubjectEntityConfiguration());
		assertEquals(1, chain.getSubordinateStatements().size());
		assertEquals(anchorEC, chain.getTrustAnchorConfiguration());
	}


	@Test
	public void testRetrieve_ecInit_anchorECNotFetchable_usesProvidedEC() {

		// The provided trust anchor EC must be used without fetching it; only
		// the anchor's fetch endpoint (subordinate statement) is reachable.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID)); // note: no putEC(anchorEC)

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}


	@Test
	public void testRetrieve_ecInit_parityWithIdInit() {

		// Same topology, anchor fetchable: EC-init and ID-init must produce
		// the same chain.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		DefaultTrustChainRetriever ecRetriever = new DefaultTrustChainRetriever(statementRetriever);
		ecRetriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC), TrustChainResolveSettings.DEFAULT);
		TrustChainSet ecChains = ecRetriever.retrieve(leafEC);

		DefaultTrustChainRetriever idRetriever = new DefaultTrustChainRetriever(statementRetriever);
		idRetriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);
		TrustChainSet idChains = idRetriever.retrieve(leafEC);

		assertEquals(1, idChains.size());
		assertEquals(idChains.size(), ecChains.size());

		TrustChain ecChain = ecChains.getShortest();
		TrustChain idChain = idChains.getShortest();

		assertEquals(idChain.getSubjectEntityConfiguration(), ecChain.getSubjectEntityConfiguration());
		assertEquals(idChain.getSubordinateStatements(), ecChain.getSubordinateStatements());
		assertEquals(idChain.getTrustAnchorConfiguration(), ecChain.getTrustAnchorConfiguration());
	}


	@Test
	public void testRetrieve_ecInit_thenReInitWithIDs_clearsProvidedECs() {

		// Anchor EC is provided but NOT fetchable.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID)); // anchor EC not fetchable

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);

		// EC-init: resolves via the provided anchor EC
		retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC), TrustChainResolveSettings.DEFAULT);
		assertEquals(1, retriever.retrieve(leafEC).size());

		// Re-init with entity IDs must drop the provided ECs, so the now
		// unfetchable anchor can no longer be resolved.
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);
		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertFalse(retriever.getCollectedExceptions().isEmpty());
		assertEquals(
			"Couldn't fetch entity configuration from " + ANCHOR_ID + ": Unknown entity: " + ANCHOR_ID,
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	// ------------------------------------------------------------------
	// trust_anchor_hints early abort (OpenID Federation 1.0, section
	// 3.1.2) - soft config, off by default.
	// ------------------------------------------------------------------

	@Test
	public void testRetrieve_trustAnchorHints_disabledByDefault_mismatchIgnored() {

		// leaf declares trust_anchor_hints that exclude the configured anchor,
		// but the early-abort config is off (DEFAULT) so the chain resolves.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), Collections.singletonList(OTHER_ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}


	@Test
	public void testRetrieve_trustAnchorHints_enabled_targetHintsExcludeAnchor_abortsEarly() {

		// leaf's trust_anchor_hints exclude the configured anchor and the
		// config is on, so retrieval aborts at the target before any walk.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), Collections.singletonList(OTHER_ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), FOLLOW_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals(
			"Entity " + LEAF_ID + " trust_anchor_hints don't include a configured trust anchor",
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	@Test
	public void testRetrieve_trustAnchorHints_enabled_targetHintsIncludeAnchor_resolves() {

		// leaf's trust_anchor_hints include the configured anchor; resolves.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), FOLLOW_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}


	@Test
	public void testRetrieve_trustAnchorHints_enabled_targetNoHints_resolves() {

		// leaf has no trust_anchor_hints (optional claim absent); enabling the
		// config must not prune it.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), FOLLOW_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
	}


	@Test
	public void testRetrieve_trustAnchorHints_enabled_intermediateHintsExcludeAnchor_prunesBranch() {

		// leaf -> A -> anchor, but intermediate A's trust_anchor_hints exclude
		// the configured anchor, so the branch is pruned at A.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration aEC = mockEC(A_ID, Collections.singletonList(ANCHOR_ID), Collections.singletonList(OTHER_ANCHOR_ID), true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(A_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(aEC)
			.putEC(anchorEC)
			.putSS(A_ID, mockSS(A_ID, LEAF_ID))
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), FOLLOW_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals(
			"Aborting chain at " + A_ID + ": its trust_anchor_hints don't include a configured trust anchor",
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	@Test
	public void testRetrieve_trustAnchorHints_enabled_intermediateHintsIncludeAnchor_resolves() {

		// leaf -> A -> anchor, intermediate A's trust_anchor_hints include the
		// configured anchor, so the chain resolves.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration aEC = mockEC(A_ID, Collections.singletonList(ANCHOR_ID), Collections.singletonList(ANCHOR_ID), true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(A_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(aEC)
			.putEC(anchorEC)
			.putSS(A_ID, mockSS(A_ID, LEAF_ID))
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), FOLLOW_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());

		TrustChain chain = trustChains.getShortest();
		assertEquals(2, chain.getSubordinateStatements().size());
		assertEquals(anchorEC, chain.getTrustAnchorConfiguration());
	}


	@Test
	public void testRetrieve_trustAnchorHints_enabled_configuredAnchorWithHints_notPruned() {

		// Contrived: the configured anchor itself carries trust_anchor_hints
		// that exclude itself. As a configured anchor it must never be pruned.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, Collections.singletonList(OTHER_ANCHOR_ID), true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), FOLLOW_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}
}