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
import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.oauth2.sdk.util.cache.Cache;
import com.nimbusds.openid.federation.sdk.entities.*;
import net.minidev.json.JSONObject;
import org.junit.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.mockito.Matchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import org.mockito.invocation.InvocationOnMock;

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

	private static final EntityID LEAF_ID = new EntityID("https://leaf.example.com");
	private static final EntityID INT_ID = new EntityID("https://int.example.com");
	private static final EntityID A_ID = new EntityID("https://a.example.com");
	private static final EntityID B_ID = new EntityID("https://b.example.com");
	private static final EntityID ANCHOR_ID = new EntityID("https://anchor.example.com");
	private static final EntityID OTHER_ANCHOR_ID = new EntityID("https://other-anchor.example.com");

	private static final TrustChainResolveSettings STOP_ON_NO_MATCHING_TA_HINTS = new TrustChainResolveSettings.Builder()
			.stopOnNoMatchingTrustAnchorHints(true)
			.build();

	private static EntityConfigurationBuilder mockEC(final EntityID entityID) {

		return new EntityConfigurationBuilder(entityID);
	}

	private static SubordinateStatementBuilder mockSS(final EntityID issuer, final EntityID subject) {

		return new SubordinateStatementBuilder(issuer, subject);
	}

	private static final class EntityConfigurationBuilder {

		private final EntityID entityID;

		private List<EntityID> authorityHints;

		private List<EntityID> trustAnchorHints;

		private boolean withFetchEndpoint;

		private EntityType entityTypeMetadata;

		private RSAKey signingJWK = LEAF_JWK;

		private JWKSet jwks = LEAF_JWK_SET;

		private EntityConfigurationBuilder(final EntityID entityID) {

			this.entityID = entityID;
		}

		EntityConfigurationBuilder authorityHints(final EntityID... hints) {

			this.authorityHints = Arrays.asList(hints);
			return this;
		}

		EntityConfigurationBuilder trustAnchorHints(final EntityID... hints) {

			this.trustAnchorHints = Arrays.asList(hints);
			return this;
		}

		EntityConfigurationBuilder fetchEndpoint() {

			this.withFetchEndpoint = true;
			return this;
		}

		EntityConfigurationBuilder entityType(final EntityType entityType) {

			this.entityTypeMetadata = entityType;
			return this;
		}

		EntityConfigurationBuilder signingJWK(final RSAKey signingJWK) {

			this.signingJWK = signingJWK;
			return this;
		}

		EntityConfigurationBuilder jwks(final JWKSet jwks) {

			this.jwks = jwks;
			return this;
		}

		EntityConfiguration build() {

			long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
			EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
					entityID,
					DateUtils.fromSecondsSinceEpoch(nowTS),
					DateUtils.fromSecondsSinceEpoch(nowTS + 60),
					jwks.toPublicJWKSet());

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

			if (entityTypeMetadata != null) {
				JSONObject metadata = new JSONObject();
				metadata.put("llm", "frontier-1.0");
				claims.setMetadata(entityTypeMetadata, metadata);
			}

			try {
				return EntityConfiguration.sign(claims, signingJWK);
			} catch (JOSEException e) {
				throw new RuntimeException(e);
			}
		}
	}

	private static final class SubordinateStatementBuilder {

		private final EntityID issuer;

		private final EntityID subject;

		private RSAKey signingJWK = LEAF_JWK;

		private JWKSet subjectJwks = TA_JWK_SET;

		private Date iat;

		private Date exp;

		private SubordinateStatementBuilder(final EntityID issuer, final EntityID subject) {

			this.issuer = issuer;
			this.subject = subject;
		}

		SubordinateStatementBuilder signedBy(final RSAKey signingJWK) {

			this.signingJWK = signingJWK;
			return this;
		}

		SubordinateStatementBuilder subjectJwks(final JWKSet subjectJwks) {

			this.subjectJwks = subjectJwks;
			return this;
		}

		SubordinateStatementBuilder validity(final Date iat, final Date exp) {

			this.iat = iat;
			this.exp = exp;
			return this;
		}

		SubordinateStatement build() {

			long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
			Date statementIat = iat != null ? iat : DateUtils.fromSecondsSinceEpoch(nowTS);
			Date statementExp = exp != null ? exp : DateUtils.fromSecondsSinceEpoch(nowTS + 60);

			SubordinateStatementClaimsSet claims = new SubordinateStatementClaimsSet(
					new Issuer(issuer.getValue()),
					new Subject(subject.getValue()),
					statementIat,
					statementExp,
					subjectJwks.toPublicJWKSet());

			try {
				return SubordinateStatement.sign(claims, signingJWK);
			} catch (JOSEException e) {
				throw new RuntimeException(e);
			}
		}
	}

	private static URI fetchEndpointURI(final EntityID entityID) {

		return URI.create(entityID.getValue() + "/fetch");
	}

	private static final class EntityStatementRetrieverMock {

		private final EntityStatementRetriever retriever;

		EntityStatementRetrieverMock() {

			retriever = mock(EntityStatementRetriever.class);

			try {
				doAnswer(EntityStatementRetrieverMock::unknownEntityConfiguration)
						.when(retriever)
						.fetchEntityConfiguration(any(EntityID.class));
				doAnswer(EntityStatementRetrieverMock::unknownSubordinateStatement)
						.when(retriever)
						.fetchSubordinateStatement(any(URI.class), any(EntityID.class));
			} catch (ResolveException e) {
				throw new RuntimeException(e);
			}
		}

		EntityStatementRetrieverMock putEC(final EntityConfiguration ec) {

			EntityID entityID = ec.getClaimsSet().getSubjectEntityID();
			try {
				doReturn(ec).when(retriever).fetchEntityConfiguration(entityID);
			} catch (ResolveException e) {
				throw new RuntimeException(e);
			}
			return this;
		}

		EntityStatementRetrieverMock putSS(final EntityID authority, final SubordinateStatement ss) {

			EntityID subject = new EntityID(ss.getClaimsSet().getSubject().getValue());
			try {
				doReturn(ss).when(retriever)
						.fetchSubordinateStatement(fetchEndpointURI(authority), subject);
			} catch (ResolveException e) {
				throw new RuntimeException(e);
			}
			return this;
		}

		EntityStatementRetriever create() {

			return retriever;
		}

		private static EntityConfiguration unknownEntityConfiguration(final InvocationOnMock invocation)
				throws Throwable {

			throw new ResolveException("Unknown entity: " + invocation.getArgument(0));
		}

		private static SubordinateStatement unknownSubordinateStatement(final InvocationOnMock invocation)
				throws Throwable {

			URI fetchEndpoint = invocation.getArgument(0);
			EntityID subject = invocation.getArgument(1);
			throw new ResolveException(
					"No subordinate statement at " + fetchEndpoint + " about " + subject);
		}
	}

	private static final class TestCache<K, V> implements Cache<K, V> {

		private static final class Entry<V> {

			private final V value;

			private final Date instantExp;

			private Entry(final V value, final Date instantExp) {
				this.value = value;
				this.instantExp = instantExp;
			}
		}

		private final Map<K, Entry<V>> entries = new HashMap<>();

		@Override
		public V get(final K key) {
			Entry<V> entry = entries.get(key);
			if (entry == null) {
				return null;
			}
			if (new Date().after(entry.instantExp)) {
				return null;
			}
			return entry.value;
		}

		@Override
		public void put(final K key, final V value, final Date instantExp) {
			entries.put(key, new Entry<>(value, instantExp));
		}
	}

	private static Date validInstantExp() {

		long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
		return DateUtils.fromSecondsSinceEpoch(nowTS + 60);
	}

	private static Date expiredInstantExp() {

		long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
		return DateUtils.fromSecondsSinceEpoch(nowTS - 60);
	}

	private static Pair<Issuer, Subject> subordinateStatementCacheKey(final EntityID issuer,
			final EntityID subject) {

		return new Pair<>(new Issuer(issuer.getValue()), new Subject(subject.getValue()));
	}

	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
				.signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf)
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertEquals(1, trustChainSet.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());

		TrustChain trustChain = trustChainSet.getShortest();
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(1, trustChain.getSubordinateStatements().size());
		assertEquals(anchorAboutLeaf, trustChain.getSubordinateStatements().get(0));
		assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
	}

	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID_oneIntermediate()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityConfiguration intEC = mockEC(INT_ID)
				.authorityHints(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(INT_JWK)
				.jwks(INT_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(INT_ID)
				.entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement intAboutLeaf = mockSS(INT_ID, LEAF_ID)
				.signedBy(INT_JWK)
				.subjectJwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement anchorAboutInt = mockSS(ANCHOR_ID, INT_ID)
				.signedBy(TA_JWK)
				.subjectJwks(INT_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putEC(intEC)
				.putEC(leafEC)
				.putSS(INT_ID, intAboutLeaf)
				.putSS(ANCHOR_ID, anchorAboutInt)
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertEquals(1, trustChainSet.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());

		TrustChain trustChain = trustChainSet.getShortest();
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(2, trustChain.getSubordinateStatements().size());
		assertEquals(intAboutLeaf, trustChain.getSubordinateStatements().get(0));
		assertEquals(anchorAboutInt, trustChain.getSubordinateStatements().get(1));
		assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
	}

	@Test
	public void testInitWithTrustAnchor_retrieveByEntityConfiguration() {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
				.signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf)
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(leafEC);

		assertEquals(1, trustChainSet.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());

		TrustChain trustChain = trustChainSet.getShortest();
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(1, trustChain.getSubordinateStatements().size());
		assertEquals(anchorAboutLeaf, trustChain.getSubordinateStatements().get(0));
		assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
	}

	@Test
	public void testInitWithTrustAnchor_RetrieveByEntityID_leafECNotReachable()
			throws Exception {

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				new EntityStatementRetrieverMock().create());

		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Unknown entity: " + LEAF_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID_leafECReturns404()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Unknown entity: "
				+ LEAF_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID_taECReturns404()
			throws Exception {

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(leafEC)
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Couldn't fetch entity configuration from " + ANCHOR_ID + ": Unknown entity: "
				+ ANCHOR_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testRetrieve_subordinateStatementNotWithinValidityWindow()
			throws Exception {

		Date now = DateUtils.nowWithSecondsPrecision();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date futureIat = DateUtils.fromSecondsSinceEpoch(nowTS + 60);
		Date futureExp = DateUtils.fromSecondsSinceEpoch(nowTS + 120);

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
				.signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET)
				.validity(futureIat, futureExp)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf)
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Subordinate statement is not within its validity window: "
				+ ANCHOR_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID_taFetchEndpointReturns404()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET).build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putEC(leafEC)
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);

		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Couldn't fetch subordinate statement from " + ANCHOR_ID.getValue()
				+ "/fetch: No subordinate statement at " + ANCHOR_ID.getValue()
				+ "/fetch about " + LEAF_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testInitWithTrustAnchor_illegalTrustAnchorsSet() {

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				new EntityStatementRetrieverMock().create());

		try {
			retriever.initWithTrustAnchorEntityIDs(Collections.emptySet(),
					TrustChainResolveSettings.DEFAULT);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchors must not be empty", e.getMessage());
		}
	}

	@Test
	public void testInitWithTrustAnchorEC_retrieveByEntityConfiguration_illegalTrustAnchorsSet() {

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				new EntityStatementRetrieverMock().create());

		try {
			retriever.initWithTrustAnchorEntityConfigurations(Collections.emptySet(),
					TrustChainResolveSettings.DEFAULT);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchor entity configurations must not be empty", e.getMessage());
		}
	}

	@Test
	public void testRetrieve_loop_selfReference() {

		// leaf -> leaf
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(LEAF_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				new EntityStatementRetrieverMock().create());
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Loop detected in authority_hints at "
				+ LEAF_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testRetrieve_loop_directCycle_noAnchor() {

		// leaf -> A -> leaf (no anchor reachable)
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(A_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityConfiguration aEC = mockEC(A_ID).authorityHints(LEAF_ID).fetchEndpoint().build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(aEC)
				.putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Loop detected in authority_hints at "
				+ LEAF_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testRetrieve_loop_intermediateCycle_noAnchor() {

		// leaf -> A -> B -> A (no anchor reachable)
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(A_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityConfiguration aEC = mockEC(A_ID)
				.authorityHints(B_ID)
				.fetchEndpoint()
				.build();

		EntityConfiguration bEC = mockEC(B_ID)
				.authorityHints(A_ID)
				.fetchEndpoint()
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(aEC)
				.putEC(bEC)
				.putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
				.putSS(B_ID, mockSS(B_ID, A_ID).build())
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Loop detected in authority_hints at " + A_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testRetrieve_loop_cycleWithValidExit() {

		// leaf -> A, A -> B + anchor, B -> A (loop), anchor terminates.
		// The looping B branch is dropped; the anchor branch yields one chain.
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(A_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityConfiguration aEC = mockEC(A_ID)
				.authorityHints(B_ID, ANCHOR_ID)
				.fetchEndpoint()
				.build();

		EntityConfiguration bEC = mockEC(B_ID)
				.authorityHints(A_ID)
				.fetchEndpoint()
				.build();

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(aEC)
				.putEC(bEC)
				.putEC(anchorEC)
				.putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
				.putSS(B_ID, mockSS(B_ID, A_ID).build())
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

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
	public void testRetrieve_diamondTopology_twoChains() {

		// leaf -> A,B ; A -> anchor ; B -> anchor : two distinct chains.
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(A_ID, B_ID)
				.build();

		EntityConfiguration aEC = mockEC(A_ID)
				.authorityHints(ANCHOR_ID)
				.fetchEndpoint()
				.build();

		EntityConfiguration bEC = mockEC(B_ID)
				.authorityHints(ANCHOR_ID)
				.fetchEndpoint()
				.build();

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(aEC)
				.putEC(bEC)
				.putEC(anchorEC)
				.putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
				.putSS(B_ID, mockSS(B_ID, LEAF_ID).build())
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build())
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, B_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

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
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
				.create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
				TrustChainResolveSettings.DEFAULT);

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
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
				.create(); // note: no putEC(anchorEC)

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}

	@Test
	public void testRetrieve_ecInit_parityWithIdInit() {

		// Same topology, anchor fetchable: EC-init and ID-init must produce
		// the same chain.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK)
				.jwks(TA_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever ecRetriever = new DefaultTrustChainRetriever(statementRetriever);
		ecRetriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
				TrustChainResolveSettings.DEFAULT);
		TrustChainSet ecChains = ecRetriever.retrieve(leafEC);

		DefaultTrustChainRetriever idRetriever = new DefaultTrustChainRetriever(statementRetriever);
		idRetriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);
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
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build()).create(); // anchor EC not
												// fetchable

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);

		// EC-init: resolves via the provided anchor EC
		retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
				TrustChainResolveSettings.DEFAULT);
		assertEquals(1, retriever.retrieve(leafEC).size());

		// Re-init with entity IDs must drop the provided ECs, so the now
		// unfetchable anchor can no longer be resolved.
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);
		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertFalse(retriever.getCollectedExceptions().isEmpty());
		assertEquals("Couldn't fetch entity configuration from " + ANCHOR_ID + ": Unknown entity: "
				+ ANCHOR_ID,
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	// ------------------------------------------------------------------
	// trust_anchor_hints early abort (OpenID Federation 1.0, section
	// 3.1.2) - soft config, off by default.
	// ------------------------------------------------------------------

	@Test
	public void testRetrieve_trustAnchorHints_disabledByDefault_mismatchIgnored() {

		// leaf declares trust_anchor_hints that exclude the configured anchor,
		// but the early-abort config is off (DEFAULT) so the chain resolves.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.trustAnchorHints(OTHER_ANCHOR_ID)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}

	@Test
	public void testRetrieve_trustAnchorHints_enabled_targetHintsExcludeAnchor_abortsEarly() {

		// leaf's trust_anchor_hints exclude the configured anchor and the
		// config is on, so retrieval aborts at the target before any walk.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.trustAnchorHints(OTHER_ANCHOR_ID)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Entity "
				+ LEAF_ID
				+ " trust_anchor_hints don't include a configured trust anchor",
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testRetrieve_trustAnchorHints_enabled_targetHintsIncludeAnchor_resolves() {

		// leaf's trust_anchor_hints include the configured anchor; resolves.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.trustAnchorHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}

	@Test
	public void testRetrieve_trustAnchorHints_enabled_targetNoHints_resolves() {

		// leaf has no trust_anchor_hints (optional claim absent); enabling the
		// config must not prune it.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
	}

	@Test
	public void testRetrieve_trustAnchorHints_enabled_intermediateHintsExcludeAnchor_prunesBranch() {

		// leaf -> A -> anchor, but intermediate A's trust_anchor_hints exclude
		// the configured anchor, so the branch is pruned at A.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration aEC = mockEC(A_ID)
				.authorityHints(ANCHOR_ID)
				.fetchEndpoint()
				.trustAnchorHints(OTHER_ANCHOR_ID)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(A_ID).signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(aEC)
				.putEC(anchorEC)
				.putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertTrue(trustChains.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals("Aborting chain at " + A_ID
				+ ": its trust_anchor_hints don't include a configured trust anchor",
				retriever.getCollectedExceptions().get(0).getMessage());
	}

	@Test
	public void testRetrieve_trustAnchorHints_enabled_intermediateHintsIncludeAnchor_resolves() {

		// leaf -> A -> anchor, intermediate A's trust_anchor_hints include the
		// configured anchor, so the chain resolves.
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration aEC = mockEC(A_ID)
				.authorityHints(ANCHOR_ID)
				.fetchEndpoint()
				.trustAnchorHints(ANCHOR_ID)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(A_ID).signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(aEC)
				.putEC(anchorEC)
				.putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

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
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.trustAnchorHints(OTHER_ANCHOR_ID)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build()).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}

	@Test
	public void testRetrieve_withCaches_entityConfigurationFetch()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
		ecCache.put(LEAF_ID, leafEC, validInstantExp());
		ecCache.put(ANCHOR_ID, anchorEC, validInstantExp());

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				statementRetriever,
				ecCache,
				null);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		verify(statementRetriever, never()).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, never()).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withoutCaches_entityConfigurationFetch() throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock().putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withCaches_subordinateStatementFetch()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();
		ssCache.put(subordinateStatementCacheKey(ANCHOR_ID, LEAF_ID), anchorAboutLeaf, validInstantExp());

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock().putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				statementRetriever,
				null, ssCache);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, never()).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withoutCaches_subordinateStatementFetch() throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock().putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withCaches_onSecondRetrieval()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock().putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
		TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever, ecCache,
				ssCache);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());

		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());

		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withoutCaches_onSecondRetrieval() throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock().putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());

		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());

		verify(statementRetriever, times(2)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(2)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(2)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withCaches_entityConfigurationOnSecondRetrieval()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
		ecCache.put(LEAF_ID, leafEC, expiredInstantExp());
		ecCache.put(ANCHOR_ID, anchorEC, validInstantExp());

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				statementRetriever,
				ecCache,
				null);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, never()).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withoutCaches_entityConfigurationOnSecondRetrieval() throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock().putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());

		verify(statementRetriever, times(2)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(2)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(2)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withCaches_subordinateStatementOnSecondRetrieval()
			throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();
		ssCache.put(subordinateStatementCacheKey(ANCHOR_ID, LEAF_ID), anchorAboutLeaf, expiredInstantExp());

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
				.putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
				statementRetriever,
				null,
				ssCache);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(1)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}

	@Test
	public void testRetrieve_withoutCaches_subordinateStatementOnSecondRetrieval() throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID).fetchEndpoint().signingJWK(TA_JWK).jwks(TA_JWK_SET)
				.build();
		EntityConfiguration leafEC = mockEC(LEAF_ID).authorityHints(ANCHOR_ID).entityType(AI_AGENT_TYPE)
				.signingJWK(LEAF_JWK).jwks(LEAF_JWK_SET).build();
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID).signedBy(TA_JWK)
				.subjectJwks(LEAF_JWK_SET).build();

		EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock().putEC(anchorEC)
				.putEC(leafEC)
				.putSS(ANCHOR_ID, anchorAboutLeaf).create();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
				TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());

		verify(statementRetriever, times(2)).fetchEntityConfiguration(LEAF_ID);
		verify(statementRetriever, times(2)).fetchEntityConfiguration(ANCHOR_ID);
		verify(statementRetriever, times(2)).fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);
	}
}