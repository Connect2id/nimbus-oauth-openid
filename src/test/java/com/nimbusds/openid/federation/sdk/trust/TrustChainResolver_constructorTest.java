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
import com.nimbusds.oauth2.sdk.http.ApacheHTTPClient;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.Test;

import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

public class TrustChainResolver_constructorTest {

	private static final RSAKey ANCHOR_JWK;
	private static final JWKSet ANCHOR_JWK_SET;

	private static final EntityID ANCHOR_ID = new EntityID("https://federation.com");

	static {
		try {
			ANCHOR_JWK = new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("a1")
					.generate();
			ANCHOR_JWK_SET = new JWKSet(ANCHOR_JWK.toPublicJWK());
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}
	}

	private static EntityConfigurationBuilder mockEC(final EntityID entityID) {

		return new EntityConfigurationBuilder(entityID);
	}

	private static final class EntityConfigurationBuilder {

		private final EntityID entityID;

		private RSAKey signingJWK;

		private JWKSet jwks;

		private long issuedAtOffsetSeconds;

		private EntityConfigurationBuilder(final EntityID entityID) {

			this.entityID = entityID;
		}

		EntityConfigurationBuilder signingJWK(final RSAKey signingJWK) {
			this.signingJWK = signingJWK;
			return this;
		}

		EntityConfigurationBuilder jwks(final JWKSet jwks) {
			this.jwks = jwks;
			return this;
		}

		EntityConfigurationBuilder issuedAtOffsetSeconds(final long issuedAtOffsetSeconds) {
			this.issuedAtOffsetSeconds = issuedAtOffsetSeconds;
			return this;
		}

		EntityConfiguration build() {

			if (signingJWK == null || jwks == null) {
				throw new IllegalStateException("signingJWK and jwks must be set");
			}

			long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
			EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
					entityID,
					DateUtils.fromSecondsSinceEpoch(nowTS + issuedAtOffsetSeconds),
					DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
					jwks.toPublicJWKSet());

			try {
				return EntityConfiguration.sign(claims, signingJWK);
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

		TrustChainRetrieverMock collectedExceptions(final List<Throwable> exceptions) {
			doReturn(exceptions).when(retriever).getCollectedExceptions();
			return this;
		}

		TrustChainRetriever create() {
			return retriever;
		}
	}

	private static Map<EntityID, JWKSet> anchorJWKMap() {
		return Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET);
	}

	private static TrustChainResolver createTestResolver(final TrustChainRetriever chainRetriever) {

		return new TrustChainResolver(
				anchorJWKMap(),
				TrustChainResolveSettings.DEFAULT,
				chainRetriever);
	}

	@Test
	public void testNullTrustAnchorJWKSet_rejected() {

		try {
			new TrustChainResolver(Collections.singletonMap(ANCHOR_ID, (JWKSet) null));
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchors map must not contain null JWK sets", e.getMessage());
		}
	}

	@Test
	public void testJWKMapConstructors() {

		Map<EntityID, JWKSet> anchors = anchorJWKMap();
		assertNotNull(new TrustChainResolver(anchors));

		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock().create();
		assertNotNull(createTestResolver(chainRetriever));
	}

	@Test
	public void testFullJWKMapConstructor_withApacheHTTPClient() {

		DefaultEntityStatementRetriever statementRetriever = new DefaultEntityStatementRetriever(
				new ApacheHTTPClient());
		TrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		Map<EntityID, JWKSet> anchors = anchorJWKMap();

		assertNotNull(new TrustChainResolver(
				anchors,
				TrustChainResolveSettings.DEFAULT,
				chainRetriever));
	}

	@Test
	public void testMinimalEntityConfigurationSetConstructor() {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();

		assertNotNull(new TrustChainResolver(Collections.singleton(anchorEC)));
	}

	@Test
	public void testFullEntityConfigurationSetConstructor() {

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();
		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock().create();

		assertNotNull(new TrustChainResolver(
				Collections.singleton(anchorEC),
				TrustChainResolveSettings.DEFAULT,
				chainRetriever));
	}

	@Test
	public void testEmptyTrustAnchorsMap_rejected() {

		try {
			new TrustChainResolver(Collections.<EntityID, JWKSet>emptyMap());
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals(
					"Either trust anchors or trust anchor entity configurations must be provided",
					e.getMessage());
		}

		try {
			new TrustChainResolver((Map<EntityID, JWKSet>) null);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals(
					"Either trust anchors or trust anchor entity configurations must be provided",
					e.getMessage());
		}
	}

	@Test
	public void testEmptyTrustAnchorEntityConfigurations_rejected() {

		try {
			new TrustChainResolver(Collections.<EntityConfiguration>emptySet());
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchor entity configurations must not be empty", e.getMessage());
		}

		try {
			TrustChainRetriever chainRetriever = new TrustChainRetrieverMock().create();
			new TrustChainResolver(
					Collections.<EntityConfiguration>emptySet(),
					TrustChainResolveSettings.DEFAULT,
					chainRetriever);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchor entity configurations must not be empty", e.getMessage());
		}
	}

	@Test
	public void testDuplicateTrustAnchorEntityID_rejected() {

		Set<EntityConfiguration> trustAnchorECs = new HashSet<>();

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();
		EntityConfiguration anchorECSameSubject = mockEC(ANCHOR_ID)
				.issuedAtOffsetSeconds(1)
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();

		trustAnchorECs.add(anchorEC);
		trustAnchorECs.add(anchorECSameSubject);

		try {
			new TrustChainResolver(trustAnchorECs);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Duplicate trust anchor entity ID: " + ANCHOR_ID, e.getMessage());
		}
	}

	@Test
	public void testNullSettings_rejected() {

		TrustChainRetriever chainRetriever = new TrustChainRetrieverMock().create();

		try {
			new TrustChainResolver(anchorJWKMap(), null, chainRetriever);
			fail();
		} catch (NullPointerException e) {
			// Objects.requireNonNull — no application message to assert
		}

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();

		try {
			new TrustChainResolver(
					Collections.singleton(anchorEC),
					null,
					chainRetriever);
			fail();
		} catch (NullPointerException e) {
			// Objects.requireNonNull — no application message to assert
		}
	}

	@Test
	public void testNullRetriever_rejected() {

		try {
			new TrustChainResolver(anchorJWKMap(), TrustChainResolveSettings.DEFAULT, null);
			fail();
		} catch (NullPointerException e) {
			// Objects.requireNonNull — no application message to assert
		}

		EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
				.signingJWK(ANCHOR_JWK)
				.jwks(ANCHOR_JWK_SET)
				.build();

		try {
			new TrustChainResolver(
					Collections.singleton(anchorEC),
					TrustChainResolveSettings.DEFAULT,
					null);
			fail();
		} catch (NullPointerException e) {
			// Objects.requireNonNull — no application message to assert
		}
	}
}
