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

	private static final TrustChainResolveSettings STOP_ON_NO_MATCHING_TA_HINTS =
		new TrustChainResolveSettings.Builder()
			.stopOnNoMatchingTrustAnchorHints(true)
			.build();


	private static EntityConfiguration mockEC(final EntityID entityID,
						  final List<EntityID> authorityHints,
						  final boolean withFetchEndpoint) {

		return mockEC(entityID, authorityHints, null, withFetchEndpoint);
	}


	private static EntityConfiguration mockEC(final EntityID entityID,
						  final List<EntityID> authorityHints,
						  final List<EntityID> trustAnchorHints,
						  final boolean withFetchEndpoint) {

		return mockEC(entityID, authorityHints, trustAnchorHints, withFetchEndpoint, null, LEAF_JWK, LEAF_JWK_SET);
	}


	private static EntityConfiguration mockEC(final EntityID entityID,
						  final List<EntityID> authorityHints,
						  final boolean withFetchEndpoint,
						  final EntityType entityTypeMetadata,
						  final RSAKey signingJWK,
						  final JWKSet jwks) {

		return mockEC(entityID, authorityHints, null, withFetchEndpoint, entityTypeMetadata, signingJWK, jwks);
	}


	private static EntityConfiguration mockEC(final EntityID entityID,
						  final List<EntityID> authorityHints,
						  final List<EntityID> trustAnchorHints,
						  final boolean withFetchEndpoint,
						  final EntityType entityTypeMetadata,
						  final RSAKey signingJWK,
						  final JWKSet jwks) {

		long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
		EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
			entityID,
			DateUtils.fromSecondsSinceEpoch(nowTS),
			DateUtils.fromSecondsSinceEpoch(nowTS + 60),
			jwks.toPublicJWKSet()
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


	private static SubordinateStatement mockSS(final EntityID issuer, final EntityID subject) {

		return mockSS(issuer, subject, LEAF_JWK, TA_JWK_SET);
	}


	private static SubordinateStatement mockSS(final EntityID issuer,
						 final EntityID subject,
						 final RSAKey signingJWK,
						 final JWKSet subjectJwks) {

		long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
		return mockSS(
			issuer,
			subject,
			signingJWK,
			subjectJwks,
			DateUtils.fromSecondsSinceEpoch(nowTS),
			DateUtils.fromSecondsSinceEpoch(nowTS + 60));
	}


	private static SubordinateStatement mockSS(final EntityID issuer,
						 final EntityID subject,
						 final RSAKey signingJWK,
						 final JWKSet subjectJwks,
						 final Date iat,
						 final Date exp) {

		// The signing JWK must not be present in the statement jwks
		SubordinateStatementClaimsSet claims = new SubordinateStatementClaimsSet(
			new Issuer(issuer.getValue()),
			new Subject(subject.getValue()),
			iat,
			exp,
			subjectJwks.toPublicJWKSet()
		);

		try {
			return SubordinateStatement.sign(claims, signingJWK);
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


	private static final class CountingMapStatementRetriever implements EntityStatementRetriever {

		private final MapStatementRetriever delegate = new MapStatementRetriever();

		private int entityConfigurationFetchCount;

		private int subordinateStatementFetchCount;


		CountingMapStatementRetriever putEC(final EntityConfiguration ec) {
			delegate.putEC(ec);
			return this;
		}


		CountingMapStatementRetriever putSS(final EntityID authority, final SubordinateStatement ss) {
			delegate.putSS(authority, ss);
			return this;
		}


		int getEntityConfigurationFetchCount() {
			return entityConfigurationFetchCount;
		}


		int getSubordinateStatementFetchCount() {
			return subordinateStatementFetchCount;
		}


		@Override
		public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
			entityConfigurationFetchCount++;
			return delegate.fetchEntityConfiguration(target);
		}


		@Override
		public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject)
			throws ResolveException {

			subordinateStatementFetchCount++;
			return delegate.fetchSubordinateStatement(fetchEndpoint, subject);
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

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putEC(leafEC)
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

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

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration intEC = mockEC(INT_ID, Collections.singletonList(ANCHOR_ID), true, null, INT_JWK, INT_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(INT_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement intAboutLeaf = mockSS(INT_ID, LEAF_ID, INT_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutInt = mockSS(ANCHOR_ID, INT_ID, TA_JWK, INT_JWK_SET);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putEC(intEC)
			.putEC(leafEC)
			.putSS(INT_ID, intAboutLeaf)
			.putSS(ANCHOR_ID, anchorAboutInt);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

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

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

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

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(new MapStatementRetriever());
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals(
			"Unknown entity: " + LEAF_ID,
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID_leafECReturns404()
		throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals(
			"Unknown entity: " + LEAF_ID,
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID_taECReturns404()
		throws Exception {

		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(leafEC);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals(
			"Couldn't fetch entity configuration from " + ANCHOR_ID + ": Unknown entity: " + ANCHOR_ID,
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	@Test
	public void testRetrieve_subordinateStatementNotWithinValidityWindow()
		throws Exception {

		Date now = DateUtils.nowWithSecondsPrecision();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date futureIat = DateUtils.fromSecondsSinceEpoch(nowTS + 60);
		Date futureExp = DateUtils.fromSecondsSinceEpoch(nowTS + 120);

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET, futureIat, futureExp);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putEC(leafEC)
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals(
			"Subordinate statement is not within its validity window: " + ANCHOR_ID,
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	@Test
	public void testInitWithTrustAnchor_retrieveByEntityID_taFetchEndpointReturns404()
		throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putEC(leafEC);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE);

		assertTrue(trustChainSet.isEmpty());
		assertEquals(1, retriever.getCollectedExceptions().size());
		assertEquals(
			"Couldn't fetch subordinate statement from " + ANCHOR_ID.getValue() + "/fetch: No subordinate statement at " + ANCHOR_ID.getValue() + "/fetch about " + LEAF_ID,
			retriever.getCollectedExceptions().get(0).getMessage()
		);
	}


	@Test
	public void testInitWithTrustAnchor_illegalTrustAnchorsSet() {

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(new MapStatementRetriever());

		try {
			retriever.initWithTrustAnchorEntityIDs(Collections.emptySet(), TrustChainResolveSettings.DEFAULT);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchors must not be empty", e.getMessage());
		}
	}


	@Test
	public void testInitWithTrustAnchorEC_retrieveByEntityConfiguration_illegalTrustAnchorsSet() {

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(new MapStatementRetriever());

		try {
			retriever.initWithTrustAnchorEntityConfigurations(Collections.emptySet(), TrustChainResolveSettings.DEFAULT);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchor entity configurations must not be empty", e.getMessage());
		}
	}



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
	public void testRetrieve_diamondTopology_twoChains() {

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
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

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
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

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
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true);
		EntityConfiguration aEC = mockEC(A_ID, Collections.singletonList(ANCHOR_ID), Collections.singletonList(OTHER_ANCHOR_ID), true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(A_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(aEC)
			.putEC(anchorEC)
			.putSS(A_ID, mockSS(A_ID, LEAF_ID))
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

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
		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, Collections.singletonList(OTHER_ANCHOR_ID), true);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false);

		MapStatementRetriever statementRetriever = new MapStatementRetriever()
			.putEC(anchorEC)
			.putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID));

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

		TrustChainSet trustChains = retriever.retrieve(leafEC);

		assertEquals(1, trustChains.size());
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
	}


	@Test
	public void testRetrieve_withCaches_reusesOnSecondRetrieval()
		throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET);

		CountingMapStatementRetriever statementRetriever = new CountingMapStatementRetriever()
			.putEC(anchorEC)
			.putEC(leafEC)
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
		TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
			statementRetriever,
			ecCache,
			ssCache);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());

		int ecFetchesAfterFirst = statementRetriever.getEntityConfigurationFetchCount();
		int ssFetchesAfterFirst = statementRetriever.getSubordinateStatementFetchCount();
		assertEquals(2, ecFetchesAfterFirst);
		assertEquals(1, ssFetchesAfterFirst);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		assertEquals(ecFetchesAfterFirst, statementRetriever.getEntityConfigurationFetchCount());
		assertEquals(ssFetchesAfterFirst, statementRetriever.getSubordinateStatementFetchCount());
	}


	@Test
	public void testRetrieve_withCaches_entityConfigurationCacheHit()
		throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET);

		TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
		ecCache.put(LEAF_ID, leafEC, validInstantExp());
		ecCache.put(ANCHOR_ID, anchorEC, validInstantExp());

		CountingMapStatementRetriever statementRetriever = new CountingMapStatementRetriever()
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
			statementRetriever,
			ecCache,
			null);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		assertEquals(0, statementRetriever.getEntityConfigurationFetchCount());
		assertEquals(1, statementRetriever.getSubordinateStatementFetchCount());
	}


	@Test
	public void testRetrieve_withCaches_subordinateStatementCacheHit()
		throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET);

		TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();
		ssCache.put(subordinateStatementCacheKey(ANCHOR_ID, LEAF_ID), anchorAboutLeaf, validInstantExp());

		CountingMapStatementRetriever statementRetriever = new CountingMapStatementRetriever()
			.putEC(anchorEC)
			.putEC(leafEC);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
			statementRetriever,
			null,
			ssCache);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		assertEquals(2, statementRetriever.getEntityConfigurationFetchCount());
		assertEquals(0, statementRetriever.getSubordinateStatementFetchCount());
	}


	@Test
	public void testRetrieve_withCaches_expiredEntityConfigurationCacheEntry_refetches()
		throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET);

		TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
		ecCache.put(LEAF_ID, leafEC, expiredInstantExp());
		ecCache.put(ANCHOR_ID, anchorEC, validInstantExp());

		CountingMapStatementRetriever statementRetriever = new CountingMapStatementRetriever()
			.putEC(leafEC)
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
			statementRetriever,
			ecCache,
			null);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		assertEquals(1, statementRetriever.getEntityConfigurationFetchCount());
		assertEquals(1, statementRetriever.getSubordinateStatementFetchCount());
	}


	@Test
	public void testRetrieve_withCaches_expiredSubordinateStatementCacheEntry_refetches()
		throws Exception {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID, null, true, null, TA_JWK, TA_JWK_SET);
		EntityConfiguration leafEC = mockEC(LEAF_ID, Collections.singletonList(ANCHOR_ID), false, AI_AGENT_TYPE, LEAF_JWK, LEAF_JWK_SET);
		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID, TA_JWK, LEAF_JWK_SET);

		TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();
		ssCache.put(subordinateStatementCacheKey(ANCHOR_ID, LEAF_ID), anchorAboutLeaf, expiredInstantExp());

		CountingMapStatementRetriever statementRetriever = new CountingMapStatementRetriever()
			.putEC(anchorEC)
			.putEC(leafEC)
			.putSS(ANCHOR_ID, anchorAboutLeaf);

		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(
			statementRetriever,
			null,
			ssCache);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), TrustChainResolveSettings.DEFAULT);

		assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE).size());
		assertEquals(2, statementRetriever.getEntityConfigurationFetchCount());
		assertEquals(1, statementRetriever.getSubordinateStatementFetchCount());
	}
}