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
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.FederationEntityMetadata;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatementClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.UnsupportedEntityTypeException;
import org.junit.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.Matchers.any;
import static org.mockito.Matchers.eq;
import static org.mockito.Matchers.isNull;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

public class TrustChainResolver_basicTest {

	private static final RSAKey ANCHOR_JWK;
	private static final JWKSet ANCHOR_JWK_SET;

	private static final RSAKey WRONG_ANCHOR_JWK;
	private static final JWKSet WRONG_ANCHOR_JWK_SET;

	private static final RSAKey LEAF_JWK;
	private static final JWKSet LEAF_JWK_SET;

	static {
		try {
			ANCHOR_JWK = new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("a1")
					.generate();
			ANCHOR_JWK_SET = new JWKSet(ANCHOR_JWK.toPublicJWK());

			WRONG_ANCHOR_JWK = new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("a2")
					.generate();
			WRONG_ANCHOR_JWK_SET = new JWKSet(WRONG_ANCHOR_JWK.toPublicJWK());

			LEAF_JWK = new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("op1")
					.generate();
			LEAF_JWK_SET = new JWKSet(LEAF_JWK.toPublicJWK());
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}
	}

	private static final EntityID ANCHOR_ID = new EntityID("https://federation.com");
	private static final EntityID OTHER_ANCHOR_ID = new EntityID("https://federation2.com");
	private static final EntityID LEAF_ID = new EntityID("https://c2id.com");

	private static final EntityType LEAF_ENTITY_TYPE = EntityType.OPENID_PROVIDER;

	private static EntityConfigurationBuilder mockEC(final EntityID entityID) {

		return new EntityConfigurationBuilder(entityID);
	}

	private static SubordinateStatementBuilder mockSS(final EntityID issuer, final EntityID subject) {

		return new SubordinateStatementBuilder(issuer, subject);
	}

	private static final class EntityConfigurationBuilder {

		private final EntityID entityID;

		private List<EntityID> authorityHints;

		private boolean withFetchEndpoint;

		private RSAKey signingJWK;

		private JWKSet jwks;

		private EntityConfigurationBuilder(final EntityID entityID) {

			this.entityID = entityID;
		}

		EntityConfigurationBuilder authorityHints(final EntityID... hints) {

			this.authorityHints = Arrays.asList(hints);
			return this;
		}

		EntityConfigurationBuilder fetchEndpoint() {

			this.withFetchEndpoint = true;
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

			if (signingJWK == null || jwks == null) {
				throw new IllegalStateException("signingJWK and jwks must be set");
			}

			long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
			EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
					entityID,
					DateUtils.fromSecondsSinceEpoch(nowTS),
					DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
					jwks.toPublicJWKSet());

			if (withFetchEndpoint) {
				FederationEntityMetadata metadata = new FederationEntityMetadata();
				metadata.setFetchEndpointURI(URI.create(entityID.getValue() + "/api"));
				claims.setMetadata(EntityType.FEDERATION_ENTITY, metadata.toJSONObject());
			}

			if (authorityHints != null) {
				claims.setAuthorityHints(authorityHints);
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

		private RSAKey signingJWK;

		private JWKSet subjectJwks;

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

			if (signingJWK == null || subjectJwks == null) {
				throw new IllegalStateException("signedBy and subjectJwks must be set");
			}

			long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
			Date statementIat = iat != null ? iat : DateUtils.fromSecondsSinceEpoch(nowTS);
			Date statementExp = exp != null ? exp : DateUtils.fromSecondsSinceEpoch(nowTS + 3600);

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

	private static final class TrustChainRetrieverMock {

		private final TrustChainRetriever retriever;

		TrustChainRetrieverMock() {

			retriever = mock(TrustChainRetriever.class);
			collectedExceptions(Collections.<Throwable>emptyList());
		}

		TrustChainRetrieverMock retrieveReturns(final EntityID target,
				final EntityType targetEntityType,
				final TrustChainSet chains) {

			try {
				doReturn(chains).when(retriever).retrieve(target, targetEntityType);
			} catch (UnsupportedEntityTypeException e) {
				throw new RuntimeException(e);
			}
			return this;
		}

		TrustChainRetrieverMock retrieveThrows(final EntityID target,
				final EntityType targetEntityType,
				final UnsupportedEntityTypeException exception) {

			try {
				doThrow(exception).when(retriever).retrieve(target, targetEntityType);
			} catch (UnsupportedEntityTypeException e) {
				throw new RuntimeException(e);
			}
			return this;
		}

		TrustChainRetrieverMock retrieveReturns(final EntityConfiguration target,
				final TrustChainSet chains) {

			doReturn(chains).when(retriever).retrieve(target);
			return this;
		}

		TrustChainRetrieverMock collectedExceptions(final List<Throwable> exceptions) {

			doReturn(exceptions).when(retriever).getCollectedExceptions();
			return this;
		}

		TrustChainRetriever create() {

			return retriever;
		}
	}

	private static TrustChainSet createValidSingleTrustChainSet() {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
				.signedBy(ANCHOR_JWK)
				.subjectJwks(LEAF_JWK_SET)
				.build();

		return singleChainSet(leafEC, anchorAboutLeaf, anchorEC);
	}

	private static TrustChainSet singleChainSet(final EntityConfiguration leafEC,
			final SubordinateStatement anchorAboutLeaf,
			final EntityConfiguration anchorEC) {

		TrustChainSet chains = new TrustChainSet();
		chains.add(new TrustChain(leafEC, Collections.singletonList(anchorAboutLeaf), anchorEC));
		return chains;
	}

	private static TrustChainResolver createTestResolver(final TrustChainRetriever chainRetriever) {

		return new TrustChainResolver(
				Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET),
				TrustChainResolveSettings.DEFAULT,
				chainRetriever);
	}

	@Test
	public void testResolve_byEntityID_oneStep()
			throws Exception {

		// Given
		TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
		TrustChain expectedChain = chainsFromRetriever.getShortest();
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, null, chainsFromRetriever)
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When
		TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, null);

		// Then
		verify(chainRetriever).initWithTrustAnchorEntityIDs(
				eq(Collections.singleton(ANCHOR_ID)),
				eq(TrustChainResolveSettings.DEFAULT));
		verify(chainRetriever).retrieve(LEAF_ID, null);

		assertEquals(1, resolvedChains.size());

		TrustChain chain = resolvedChains.getShortest();
		assertEquals(expectedChain.getSubjectEntityConfiguration(), chain.getSubjectEntityConfiguration());
		assertEquals(expectedChain.getSubordinateStatements().get(0), chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
	}

	@Test
	public void testResolve_byEntityConfiguration_oneStep()
			throws Exception {

		// Given
		TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
		EntityConfiguration leafEC = chainsFromRetriever.getShortest().getSubjectEntityConfiguration();
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(leafEC, chainsFromRetriever)
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When
		TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(leafEC);

		// Then
		verify(chainRetriever).initWithTrustAnchorEntityIDs(
				eq(Collections.singleton(ANCHOR_ID)),
				eq(TrustChainResolveSettings.DEFAULT));
		verify(chainRetriever).retrieve(leafEC);

		assertEquals(1, resolvedChains.size());

		TrustChain chain = resolvedChains.getShortest();
		assertEquals(leafEC, chain.getSubjectEntityConfiguration());
		assertEquals(
				chainsFromRetriever.getShortest().getSubordinateStatements().get(0),
				chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
	}

	@Test
	public void testResolve_forwardsEntityType()
			throws Exception {

		// Given
		TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, LEAF_ENTITY_TYPE, chainsFromRetriever)
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When
		TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, LEAF_ENTITY_TYPE);

		// Then
		verify(chainRetriever).retrieve(LEAF_ID, LEAF_ENTITY_TYPE);
		assertEquals(1, resolvedChains.size());
	}

	@Test
	public void testResolve_unsupportedEntityType()
			throws Exception {

		// Given
		UnsupportedEntityTypeException unsupportedEntityType = new UnsupportedEntityTypeException(
				"Entity " + LEAF_ID + " is not " + LEAF_ENTITY_TYPE.getValue());
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveThrows(LEAF_ID, LEAF_ENTITY_TYPE, unsupportedEntityType)
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(LEAF_ID, LEAF_ENTITY_TYPE);
			fail();
		} catch (UnsupportedEntityTypeException e) {
			assertEquals(unsupportedEntityType.getMessage(), e.getMessage());
		}

		verify(chainRetriever).retrieve(LEAF_ID, LEAF_ENTITY_TYPE);
	}

	@Test
	public void testResolve_targetIsTrustAnchor()
			throws Exception {

		// Given
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock().create();
		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(ANCHOR_ID, null);
			fail();
		} catch (ResolveException e) {
			assertEquals("Target is trust anchor", e.getMessage());
		}

		verify(chainRetriever, never()).retrieve(any(EntityID.class), isNull(EntityType.class));
	}

	@Test
	public void testResolve_emptyFetch_noExceptions()
			throws Exception {

		// Given
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, null, new TrustChainSet())
				.collectedExceptions(Collections.<Throwable>emptyList())
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(LEAF_ID, null);
			fail();
		} catch (ResolveException e) {
			assertEquals("No trust chain leading up to a trust anchor", e.getMessage());
			assertTrue(e.getCauses().isEmpty());
		}
	}

	@Test
	public void testResolve_emptyFetch_singleException()
			throws Exception {

		// Given
		ResolveException cause = new ResolveException("Fetch failed");
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, null, new TrustChainSet())
				.collectedExceptions(Collections.<Throwable>singletonList(cause))
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(LEAF_ID, null);
			fail();
		} catch (ResolveException e) {
			assertEquals("Couldn't resolve trust chain: Fetch failed", e.getMessage());
			assertEquals(1, e.getCauses().size());
		}
	}

	@Test
	public void testResolve_emptyFetch_multipleExceptions()
			throws Exception {

		// Given
		List<Throwable> causes = new LinkedList<>();
		causes.add(new ResolveException("First cause"));
		causes.add(new ResolveException("Second cause"));

		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, null, new TrustChainSet())
				.collectedExceptions(causes)
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(LEAF_ID, null);
			fail();
		} catch (ResolveException e) {
			assertEquals("Couldn't resolve trust chain due to multiple causes", e.getMessage());
			assertEquals(2, e.getCauses().size());
		}
	}

	@Test
	public void testResolve_chainOutsideValidityWindow()
			throws Exception {

		// Given
		long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
		Date expiredIat = DateUtils.fromSecondsSinceEpoch(nowTS - 7200);
		Date expiredExp = DateUtils.fromSecondsSinceEpoch(nowTS - 3600);

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(ANCHOR_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement expiredAnchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
				.signedBy(ANCHOR_JWK)
				.subjectJwks(LEAF_JWK_SET)
				.validity(expiredIat, expiredExp)
				.build();

		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, null,
						singleChainSet(leafEC, expiredAnchorAboutLeaf, anchorEC))
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(LEAF_ID, null);
			fail();
		} catch (ResolveException e) {
			assertEquals(
					"Couldn't resolve trust chain: Trust chain is not within its validity window",
					e.getMessage());
			assertEquals(1, e.getCauses().size());
		}
	}

	@Test
	public void testResolve_noTrustAnchorJWK()
			throws Exception {

		// Given — resolver configured with ANCHOR_ID only; chain ends at OTHER_ANCHOR_ID
		EntityConfiguration otherAnchorEC = mockEC(OTHER_ANCHOR_ID)
				.fetchEndpoint()
				.signingJWK(WRONG_ANCHOR_JWK)
				.jwks(WRONG_ANCHOR_JWK_SET)
				.build();

		EntityConfiguration leafEC = mockEC(LEAF_ID)
				.authorityHints(OTHER_ANCHOR_ID)
				.signingJWK(LEAF_JWK)
				.jwks(LEAF_JWK_SET)
				.build();

		SubordinateStatement otherAnchorAboutLeaf = mockSS(OTHER_ANCHOR_ID, LEAF_ID)
				.signedBy(WRONG_ANCHOR_JWK)
				.subjectJwks(LEAF_JWK_SET)
				.build();

		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, null,
						singleChainSet(leafEC, otherAnchorAboutLeaf, otherAnchorEC))
				.create();

		TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(LEAF_ID, null);
			fail();
		} catch (ResolveException e) {
			assertEquals(
					"Couldn't resolve trust chain: No trust anchor JWK set available for "
							+ OTHER_ANCHOR_ID,
					e.getMessage());
			assertEquals(1, e.getCauses().size());
		}
	}

	@Test
	public void testResolve_signatureVerificationFailed()
			throws Exception {

		// Given — chain signed with ANCHOR_JWK; resolver configured with a different
		// anchor key
		TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
				.retrieveReturns(LEAF_ID, null, chainsFromRetriever)
				.create();

		TrustChainResolver resolverUnderTest = new TrustChainResolver(
				Collections.singletonMap(ANCHOR_ID, WRONG_ANCHOR_JWK_SET),
				TrustChainResolveSettings.DEFAULT,
				chainRetriever);

		// When / Then
		try {
			resolverUnderTest.resolveTrustChains(LEAF_ID, null);
			fail();
		} catch (ResolveException e) {
			assertTrue(e.getMessage().startsWith(
					"Couldn't resolve trust chain: Invalid subordinate statement from "
							+ ANCHOR_ID));
			assertEquals(1, e.getCauses().size());
		}
	}
}
