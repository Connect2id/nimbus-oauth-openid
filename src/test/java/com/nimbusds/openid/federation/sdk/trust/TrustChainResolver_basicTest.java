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
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;


public class TrustChainResolver_basicTest extends TestCase {
	
	// Anchor
	private static final Issuer ANCHOR_ISSUER = new Issuer("https://federation.com");
	
	private static final URI ANCHOR_FEDERATION_API_URI = URI.create(ANCHOR_ISSUER + "/api");
	
	private static final JWKSet ANCHOR_JWK_SET;
	
	private static final EntityConfigurationClaimsSet ANCHOR_EC_CLAIMS;
	
	private static final EntityConfiguration ANCHOR_EC;
	
	// Leaf
	private static final Issuer OP_ISSUER = new Issuer("https://c2id.com");
	
	private static final JWKSet OP_JWK_SET;
	
	private static final OIDCProviderMetadata OP_METADATA;
	
	private static final EntityConfigurationClaimsSet OP_EC_CLAIMS;
	
	private static final EntityConfiguration OP_EC;
	
	private static final SubordinateStatementClaimsSet ANCHOR_SS_ABOUT_OP_CLAIMS;
	
	private static final SubordinateStatement ANCHOR_SS_ABOUT_OP;
	
	
	static {
		try {
			long nowTs = DateUtils.toSecondsSinceEpoch(new Date());
			
			ANCHOR_JWK_SET = new JWKSet(
				new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("a1")
					.generate()
			);
			
			OP_JWK_SET = new JWKSet(
				new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("op1")
					.generate()
			);
			
			OP_METADATA = new OIDCProviderMetadata(OP_ISSUER, Collections.singletonList(SubjectType.PAIRWISE), URI.create(OP_ISSUER + "/jwks.json"));
			OP_METADATA.applyDefaults();
			
			OP_EC_CLAIMS = new EntityConfigurationClaimsSet(
				new EntityID(OP_ISSUER),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				OP_JWK_SET.toPublicJWKSet());
			OP_EC_CLAIMS.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
			OP_EC_CLAIMS.setAuthorityHints(Collections.singletonList(new EntityID(ANCHOR_ISSUER.getValue())));
			
			OP_EC = EntityConfiguration.sign(OP_EC_CLAIMS, OP_JWK_SET.getKeyByKeyId("op1"));
			
			ANCHOR_EC_CLAIMS = new EntityConfigurationClaimsSet(
				new EntityID(ANCHOR_ISSUER),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				ANCHOR_JWK_SET.toPublicJWKSet());
			FederationEntityMetadata federationEntityMetadata = new FederationEntityMetadata();
			federationEntityMetadata.setFetchEndpointURI(ANCHOR_FEDERATION_API_URI);
			ANCHOR_EC_CLAIMS.setMetadata(EntityType.FEDERATION_ENTITY, federationEntityMetadata.toJSONObject());
			
			ANCHOR_EC = EntityConfiguration.sign(ANCHOR_EC_CLAIMS, ANCHOR_JWK_SET.getKeyByKeyId("a1"));
			
			ANCHOR_SS_ABOUT_OP_CLAIMS = new SubordinateStatementClaimsSet(
				ANCHOR_ISSUER,
				new Subject(OP_ISSUER.getValue()),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				OP_JWK_SET.toPublicJWKSet());
			
			ANCHOR_SS_ABOUT_OP = SubordinateStatement.sign(ANCHOR_SS_ABOUT_OP_CLAIMS, ANCHOR_JWK_SET.getKeyByKeyId("a1"));
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}
	
	
	public void testFetch_emptyTrustAnchors() {
		
		try {
			new DefaultTrustChainRetriever(new DefaultEntityStatementRetriever())
				.retrieve(new EntityID("https://example.com"), null, Collections.<EntityID>emptySet());
			fail();
		} catch (IllegalArgumentException | InvalidEntityMetadataException e) {
			assertEquals("The trust anchors must not be empty", e.getMessage());
		}
	}
	
	
	public void testSimple_fetchStatement_oneStep() throws ResolveException, InvalidEntityMetadataException {
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return OP_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				}
				throw new ResolveException("Exception");
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		assertEquals(Constraints.NONE, chainRetriever.getConstraints());
		
		TrustChainSet trustChains = chainRetriever.retrieve(new EntityID(OP_ISSUER), null, Collections.singleton(new EntityID(ANCHOR_ISSUER)));
		
		assertEquals(1, trustChains.size());
		
		TrustChain chain = trustChains.getShortest();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(ANCHOR_JWK_SET.toJSONObject(), chainRetriever.getAccumulatedTrustAnchorJWKSets().get(new EntityID(ANCHOR_ISSUER)).toJSONObject());
		assertEquals(1, chainRetriever.getAccumulatedTrustAnchorJWKSets().size());
		
		assertTrue(chainRetriever.getAccumulatedExceptions().isEmpty());
		
		// Test the resolver
		Map<EntityID,JWKSet> anchors = Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET);
		TrustChainResolver resolver = new TrustChainResolver(anchors, Constraints.NONE, statementRetriever);
		assertEquals(anchors, resolver.getTrustAnchors());
		assertEquals(Constraints.NONE, resolver.getConstraints());
		
		TrustChainSet resolvedChains = resolver.resolveTrustChains(new EntityID(OP_ISSUER));
		
		chain = resolvedChains.getShortest();
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(1, resolvedChains.size());
		
		// Test the resolver, no configured anchor JWK set
		anchors = Collections.singletonMap(new EntityID(ANCHOR_ISSUER), null);
		resolver = new TrustChainResolver(anchors, Constraints.NONE, statementRetriever);
		assertEquals(anchors, resolver.getTrustAnchors());
		
		resolvedChains = resolver.resolveTrustChains(new EntityID(OP_ISSUER));
		
		chain = resolvedChains.getShortest();
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(1, resolvedChains.size());
	}
	
	
	public void testSimple_fetchStatement_oneStep_withOPMetadataValidator() throws ResolveException, InvalidEntityMetadataException {
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return OP_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				}
				throw new ResolveException("Exception");
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		assertEquals(Constraints.NONE, chainRetriever.getConstraints());
		
		final AtomicBoolean opMetadataValidatorCalled = new AtomicBoolean(false);
		
		EntityMetadataValidator opMetadataValidator = new EntityMetadataValidator() {
			@Override
			public EntityType getType() {
				return EntityType.OPENID_PROVIDER;
			}
			
			
			@Override
			public void validate(EntityID entityID, JSONObject metadata) throws InvalidEntityMetadataException {
				opMetadataValidatorCalled.set(true);
				if (metadata == null || metadata.isEmpty()) {
					throw new InvalidEntityMetadataException("Missing required OP metadata for " + entityID);
				}
			}
		};
		
		TrustChainSet trustChains = chainRetriever.retrieve(
			new EntityID(OP_ISSUER),
			opMetadataValidator,
			Collections.singleton(new EntityID(ANCHOR_ISSUER)));
		
		assertTrue(opMetadataValidatorCalled.get());
		opMetadataValidatorCalled.set(false);
		assertEquals(1, trustChains.size());
		
		TrustChain chain = trustChains.getShortest();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(ANCHOR_JWK_SET.toJSONObject(), chainRetriever.getAccumulatedTrustAnchorJWKSets().get(new EntityID(ANCHOR_ISSUER)).toJSONObject());
		assertEquals(1, chainRetriever.getAccumulatedTrustAnchorJWKSets().size());
		
		assertTrue(chainRetriever.getAccumulatedExceptions().isEmpty());
		
		// Test the resolver
		Map<EntityID,JWKSet> anchors = Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET);
		TrustChainResolver resolver = new TrustChainResolver(anchors, Constraints.NONE, statementRetriever);
		assertEquals(anchors, resolver.getTrustAnchors());
		assertEquals(Constraints.NONE, resolver.getConstraints());
		
		TrustChainSet resolvedChains = resolver.resolveTrustChains(new EntityID(OP_ISSUER), opMetadataValidator);
		assertTrue(opMetadataValidatorCalled.get());
		opMetadataValidatorCalled.set(false);
		
		chain = resolvedChains.getShortest();
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(1, resolvedChains.size());
		
		// Test the resolver, no configured anchor JWK set
		anchors = Collections.singletonMap(new EntityID(ANCHOR_ISSUER), null);
		resolver = new TrustChainResolver(anchors, Constraints.NONE, statementRetriever);
		assertEquals(anchors, resolver.getTrustAnchors());
		
		resolvedChains = resolver.resolveTrustChains(new EntityID(OP_ISSUER), opMetadataValidator);
		
		assertTrue(opMetadataValidatorCalled.get());
		opMetadataValidatorCalled.set(false);
		
		chain = resolvedChains.getShortest();
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(1, resolvedChains.size());
	}
	
	
	public void testSimple_fetchStatement_oneStep_withOPMetadataValidator_missingOPMetadata() throws ResolveException, JOSEException {
		
		Date now = DateUtils.nowWithSecondsPrecision();
		
		EntityConfigurationClaimsSet opECClaims = new EntityConfigurationClaimsSet(
			new EntityID(OP_ISSUER),
			DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now)),
			DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) + 3600),
			OP_JWK_SET.toPublicJWKSet());
		opECClaims.setMetadata(EntityType.OPENID_PROVIDER, null); // to fail validation
		opECClaims.setAuthorityHints(Collections.singletonList(new EntityID(ANCHOR_ISSUER.getValue())));
		
		final EntityConfiguration opEC = EntityConfiguration.sign(opECClaims, OP_JWK_SET.getKeyByKeyId("op1"));
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return opEC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				}
				throw new ResolveException("Exception");
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		assertEquals(Constraints.NONE, chainRetriever.getConstraints());
		
		final AtomicBoolean opMetadataValidatorCalled = new AtomicBoolean(false);
		
		EntityMetadataValidator opMetadataValidator = new EntityMetadataValidator() {
			@Override
			public EntityType getType() {
				return EntityType.OPENID_PROVIDER;
			}
			
			
			@Override
			public void validate(EntityID entityID, JSONObject metadata) throws InvalidEntityMetadataException {
				opMetadataValidatorCalled.set(true);
				if (metadata == null || metadata.isEmpty()) {
					throw new InvalidEntityMetadataException("Missing required OP metadata for " + entityID);
				}
			}
		};
		
		try {
			chainRetriever.retrieve(
				new EntityID(OP_ISSUER),
				opMetadataValidator,
				Collections.singleton(new EntityID(ANCHOR_ISSUER)));
			fail();
		} catch (InvalidEntityMetadataException e) {
			assertEquals("Missing required OP metadata for " + OP_ISSUER, e.getMessage());
		}
		
		assertTrue(opMetadataValidatorCalled.get());
		opMetadataValidatorCalled.set(false);
		
		// Test the resolver
		Map<EntityID,JWKSet> anchors = Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET);
		TrustChainResolver resolver = new TrustChainResolver(anchors, Constraints.NONE, statementRetriever);
		assertEquals(anchors, resolver.getTrustAnchors());
		assertEquals(Constraints.NONE, resolver.getConstraints());
		
		try {
			resolver.resolveTrustChains(new EntityID(OP_ISSUER), opMetadataValidator);
			fail();
		} catch (InvalidEntityMetadataException e) {
			assertEquals("Missing required OP metadata for " + OP_ISSUER, e.getMessage());
		}
		assertTrue(opMetadataValidatorCalled.get());
	}
	
	
	public void testSimple_suppliedStatement_oneStep() throws ResolveException {
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					fail();
					return null;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				}
				throw new ResolveException("Exception");
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		assertEquals(Constraints.NONE, chainRetriever.getConstraints());
		
		TrustChainSet trustChains = chainRetriever.retrieve(OP_EC, Collections.singleton(new EntityID(ANCHOR_ISSUER)));
		
		assertEquals(1, trustChains.size());
		
		TrustChain chain = trustChains.getShortest();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(ANCHOR_JWK_SET.toJSONObject(), chainRetriever.getAccumulatedTrustAnchorJWKSets().get(new EntityID(ANCHOR_ISSUER)).toJSONObject());
		assertEquals(1, chainRetriever.getAccumulatedTrustAnchorJWKSets().size());
		
		assertTrue(chainRetriever.getAccumulatedExceptions().isEmpty());
		
		// Test the resolver
		Map<EntityID,JWKSet> anchors = Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET);
		TrustChainResolver resolver = new TrustChainResolver(anchors, Constraints.NONE, statementRetriever);
		assertEquals(anchors, resolver.getTrustAnchors());
		assertEquals(Constraints.NONE, resolver.getConstraints());
		
		TrustChainSet resolvedChains = resolver.resolveTrustChains(OP_EC);
		
		chain = resolvedChains.getShortest();
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(1, resolvedChains.size());
		
		// Test the resolver, no configured anchor JWK set
		anchors = Collections.singletonMap(new EntityID(ANCHOR_ISSUER), null);
		resolver = new TrustChainResolver(anchors, Constraints.NONE, statementRetriever);
		assertEquals(anchors, resolver.getTrustAnchors());
		
		resolvedChains = resolver.resolveTrustChains(OP_EC);
		
		chain = resolvedChains.getShortest();
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertEquals(1, resolvedChains.size());
	}
	
	
	public void testResolve_entityConfigurationRetrievalThrowsResolveException() throws InvalidEntityMetadataException {
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				throw new ResolveException("Invalid target");
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) {
				fail();
				return null;
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		
		TrustChainSet trustChains = chainRetriever.retrieve(new EntityID(OP_ISSUER), null, Collections.singleton(new EntityID(ANCHOR_ISSUER)));
		assertTrue(trustChains.isEmpty());
		
		ResolveException e1 = (ResolveException) chainRetriever.getAccumulatedExceptions().get(0);
		assertEquals("Invalid target", e1.getMessage());
		
		assertEquals(1, chainRetriever.getAccumulatedExceptions().size());
		assertEquals("Invalid target", chainRetriever.getAccumulatedExceptions().get(0).getMessage());
		
		// Test the resolver
		TrustChainResolver resolver = new TrustChainResolver(Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET), Constraints.NONE, statementRetriever);
		
		try {
			resolver.resolveTrustChains(new EntityID(OP_ISSUER));
			fail();
		} catch (ResolveException e) {
			assertEquals("Couldn't resolve trust chain: Invalid target", e.getMessage());
			assertEquals(1, e.getCauses().size());
		}
	}
	
	
	public void testResolve_noFederationAPIURI() throws InvalidEntityMetadataException {
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return OP_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					try {
						EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(ANCHOR_EC_CLAIMS.toJWTClaimsSet());
						claims.setMetadata(EntityType.FEDERATION_ENTITY, new FederationEntityMetadata().toJSONObject());
						return EntityConfiguration.sign(claims, ANCHOR_JWK_SET.getKeyByKeyId("a1"));
					} catch (ParseException | JOSEException e) {
						fail(e.getMessage());
					}
				}
				fail();
				return null;
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) {
				fail();
				return null;
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		
		TrustChainSet trustChains = chainRetriever.retrieve(new EntityID(OP_ISSUER), null, Collections.singleton(new EntityID(ANCHOR_ISSUER)));
		assertTrue(trustChains.isEmpty());
		
		ResolveException e1 = (ResolveException) chainRetriever.getAccumulatedExceptions().get(0);
		assertEquals("No federation_fetch_endpoint in metadata for https://federation.com", e1.getMessage());
		
		assertEquals(1, chainRetriever.getAccumulatedExceptions().size());
		assertEquals("No federation_fetch_endpoint in metadata for https://federation.com", chainRetriever.getAccumulatedExceptions().get(0).getMessage());
		
		// Test the resolver
		TrustChainResolver resolver = new TrustChainResolver(Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET), Constraints.NONE, statementRetriever);
		
		try {
			resolver.resolveTrustChains(new EntityID(OP_ISSUER));
			fail();
		} catch (ResolveException e) {
			assertEquals("Couldn't resolve trust chain: No federation_fetch_endpoint in metadata for https://federation.com", e.getMessage());
			assertEquals(1, e.getCauses().size());
		}
	}
	
	
	public void testResolve_fetchEntityStatementException() throws InvalidEntityMetadataException {
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return OP_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				}
				fail();
				return null;
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject)
				throws ResolveException {
				throw new ResolveException("HTTP timeout");
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		
		TrustChainSet trustChains = chainRetriever.retrieve(new EntityID(OP_ISSUER), null, Collections.singleton(new EntityID(ANCHOR_ISSUER.getValue())));
		assertTrue(trustChains.isEmpty());
		
		ResolveException e1 = (ResolveException) chainRetriever.getAccumulatedExceptions().get(0);
		assertEquals("Couldn't fetch subordinate statement from https://federation.com/api: HTTP timeout", e1.getMessage());
		
		assertEquals(1, chainRetriever.getAccumulatedExceptions().size());
		assertEquals("Couldn't fetch subordinate statement from https://federation.com/api: HTTP timeout", chainRetriever.getAccumulatedExceptions().get(0).getMessage());
		
		// Test the resolver
		TrustChainResolver resolver = new TrustChainResolver(Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET), Constraints.NONE, statementRetriever);
		
		try {
			resolver.resolveTrustChains(new EntityID(OP_ISSUER));
			fail();
		} catch (ResolveException e) {
			assertEquals("Couldn't resolve trust chain: Couldn't fetch subordinate statement from https://federation.com/api: HTTP timeout", e.getMessage());
			assertEquals(1, e.getCauses().size());
		}
	}
}
