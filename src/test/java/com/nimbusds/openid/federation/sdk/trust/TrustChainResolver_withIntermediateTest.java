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


import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import com.nimbusds.openid.federation.sdk.policy.constraints.EntityIDExactMatch;
import com.nimbusds.openid.federation.sdk.policy.constraints.EntityIDMatch;
import com.nimbusds.openid.federation.sdk.policy.constraints.NamingConstraints;
import junit.framework.TestCase;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.List;


public class TrustChainResolver_withIntermediateTest extends TestCase {
	
	// Anchor
	private static final Issuer ANCHOR_ISSUER = new Issuer("https://federation.com");
	
	private static final URI ANCHOR_FEDERATION_API_URI = URI.create(ANCHOR_ISSUER + "/api");
	
	private static final JWKSet ANCHOR_JWK_SET;
	
	private static final EntityConfigurationClaimsSet ANCHOR_EC_CLAIMS;
	
	private static final EntityConfiguration ANCHOR_EC;
	
	// Intermediate
	private static final Issuer INTERMEDIATE_ISSUER = new Issuer("https://intermediate.com");
	
	private static final URI INTERMEDIATE_FEDERATION_API_URI = URI.create(INTERMEDIATE_ISSUER + "/api");
	
	private static final JWKSet INTERMEDIATE_JWK_SET;
	
	private static final EntityConfigurationClaimsSet INTERMEDIATE_EC_CLAIMS;
	
	private static final EntityConfiguration INTERMEDIATE_EC;
	
	private static final SubordinateStatementClaimsSet ANCHOR_SS_ABOUT_INTERMEDIATE_CLAIMS;
	
	private static final SubordinateStatement ANCHOR_SS_ABOUT_INTERMEDIATE;
	
	// Leaf
	private static final Issuer OP_ISSUER = new Issuer("https://c2id.com");
	
	private static final JWKSet OP_JWK_SET;
	
	private static final OIDCProviderMetadata OP_METADATA;
	
	private static final EntityConfigurationClaimsSet OP_EC_CLAIMS;
	
	private static final EntityConfiguration OP_EC;
	
	private static final SubordinateStatementClaimsSet INTERMEDIATE_SS_ABOUT_OP_CLAIMS;
	
	private static final SubordinateStatement INTERMEDIATE_SS_ABOUT_OP;
	
	
	static {
		try {
			long nowTs = DateUtils.toSecondsSinceEpoch(new Date());
			
			ANCHOR_JWK_SET = new JWKSet(
				new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("a1")
					.generate()
			);
			
			INTERMEDIATE_JWK_SET = new JWKSet(
				new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("i1")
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
			OP_EC_CLAIMS.setAuthorityHints(Collections.singletonList(new EntityID(INTERMEDIATE_ISSUER.getValue())));
			
			OP_EC = EntityConfiguration.sign(OP_EC_CLAIMS, OP_JWK_SET.getKeyByKeyId("op1"));
			
			INTERMEDIATE_EC_CLAIMS = new EntityConfigurationClaimsSet(
				new EntityID(INTERMEDIATE_ISSUER),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				INTERMEDIATE_JWK_SET.toPublicJWKSet());
			FederationEntityMetadata federationEntityMetadata = new FederationEntityMetadata();
			federationEntityMetadata.setFetchEndpointURI(INTERMEDIATE_FEDERATION_API_URI);
			INTERMEDIATE_EC_CLAIMS.setMetadata(EntityType.FEDERATION_ENTITY, federationEntityMetadata.toJSONObject());
			INTERMEDIATE_EC_CLAIMS.setAuthorityHints(Collections.singletonList(new EntityID(ANCHOR_ISSUER.getValue())));
			
			INTERMEDIATE_EC = EntityConfiguration.sign(INTERMEDIATE_EC_CLAIMS, INTERMEDIATE_JWK_SET.getKeyByKeyId("i1"));
			
			INTERMEDIATE_SS_ABOUT_OP_CLAIMS = new SubordinateStatementClaimsSet(
				INTERMEDIATE_ISSUER,
				new Subject(OP_ISSUER.getValue()),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				OP_JWK_SET.toPublicJWKSet());
			
			INTERMEDIATE_SS_ABOUT_OP = SubordinateStatement.sign(INTERMEDIATE_SS_ABOUT_OP_CLAIMS, INTERMEDIATE_JWK_SET.getKeyByKeyId("i1"));
			
			ANCHOR_EC_CLAIMS = new EntityConfigurationClaimsSet(
				new EntityID(ANCHOR_ISSUER),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				ANCHOR_JWK_SET.toPublicJWKSet());
			federationEntityMetadata = new FederationEntityMetadata();
			federationEntityMetadata.setFetchEndpointURI(ANCHOR_FEDERATION_API_URI);
			ANCHOR_EC_CLAIMS.setMetadata(EntityType.FEDERATION_ENTITY, federationEntityMetadata.toJSONObject());
			
			ANCHOR_EC = EntityConfiguration.sign(ANCHOR_EC_CLAIMS, ANCHOR_JWK_SET.getKeyByKeyId("a1"));
			
			ANCHOR_SS_ABOUT_INTERMEDIATE_CLAIMS = new SubordinateStatementClaimsSet(
				ANCHOR_ISSUER,
				new Subject(INTERMEDIATE_ISSUER.getValue()),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				INTERMEDIATE_JWK_SET.toPublicJWKSet());

			ANCHOR_SS_ABOUT_INTERMEDIATE = SubordinateStatement.sign(ANCHOR_SS_ABOUT_INTERMEDIATE_CLAIMS, ANCHOR_JWK_SET.getKeyByKeyId("a1"));
			
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}
	
	
	public void testResolve_fetchLeafStatement()
		throws Exception {
		
		EntityStatementRetriever retriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return OP_EC;
				} else if (INTERMEDIATE_ISSUER.getValue().equals(target.getValue())) {
					return INTERMEDIATE_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (INTERMEDIATE_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_INTERMEDIATE;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else if (INTERMEDIATE_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return INTERMEDIATE_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else {
					throw new ResolveException("Exception");
				}
			}
		};
		
		// Test the chain retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(retriever);
		chainRetriever.initWithTrustAnchorEntityIDs(Collections.singleton(new EntityID(ANCHOR_ISSUER)), TrustChainResolveSettings.DEFAULT);
		
		TrustChainSet trustChains = chainRetriever.retrieve(new EntityID(OP_ISSUER), EntityType.OPENID_PROVIDER);
		
		assertTrue(chainRetriever.getCollectedExceptions().isEmpty());
		
		assertEquals(1, trustChains.size());
		
		TrustChain chain = trustChains.iterator().next();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(INTERMEDIATE_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(ANCHOR_SS_ABOUT_INTERMEDIATE, chain.getSubordinateStatements().get(1));
		assertEquals(2, chain.getSubordinateStatements().size());
		
		// Test the chain resolver
		TrustChainResolver resolver = new TrustChainResolver(Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET), Constraints.NONE, retriever);
		
		TrustChainSet resolvedChains = resolver.resolveTrustChains(new EntityID(OP_ISSUER));
		
		assertEquals(1, resolvedChains.size());
		
		chain = resolvedChains.iterator().next();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(INTERMEDIATE_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(ANCHOR_SS_ABOUT_INTERMEDIATE, chain.getSubordinateStatements().get(1));
		assertEquals(2, chain.getSubordinateStatements().size());
	}
	
	
	public void testResolve_suppliedLeafStatement() throws ResolveException {
		
		EntityStatementRetriever retriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					fail();
					return null;
				} else if (INTERMEDIATE_ISSUER.getValue().equals(target.getValue())) {
					return INTERMEDIATE_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (INTERMEDIATE_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_INTERMEDIATE;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else if (INTERMEDIATE_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return INTERMEDIATE_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else {
					throw new ResolveException("Exception");
				}
			}
		};
		
		// Test the chain retriever
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(retriever);
		chainRetriever.initWithTrustAnchorEntityIDs(Collections.singleton(new EntityID(ANCHOR_ISSUER)), TrustChainResolveSettings.DEFAULT);
		
		TrustChainSet trustChains = chainRetriever.retrieve(OP_EC);
		
		assertTrue(chainRetriever.getCollectedExceptions().isEmpty());
		
		assertEquals(1, trustChains.size());
		
		TrustChain chain = trustChains.iterator().next();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(INTERMEDIATE_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(ANCHOR_SS_ABOUT_INTERMEDIATE, chain.getSubordinateStatements().get(1));
		assertEquals(2, chain.getSubordinateStatements().size());
		
		// Test the chain resolver
		TrustChainResolver resolver = new TrustChainResolver(Collections.singletonMap(new EntityID(ANCHOR_ISSUER), ANCHOR_JWK_SET), Constraints.NONE, retriever);
		
		TrustChainSet resolvedChains = resolver.resolveTrustChains(OP_EC);
		
		assertEquals(1, resolvedChains.size());
		
		chain = resolvedChains.iterator().next();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(INTERMEDIATE_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(ANCHOR_SS_ABOUT_INTERMEDIATE, chain.getSubordinateStatements().get(1));
		assertEquals(2, chain.getSubordinateStatements().size());
	}
	
	
	public void testResolve_withMaxPathLengthConstraint()
		throws Exception {
		
		EntityStatementRetriever statementRetriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return OP_EC;
				} else if (INTERMEDIATE_ISSUER.getValue().equals(target.getValue())) {
					return INTERMEDIATE_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (INTERMEDIATE_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_INTERMEDIATE;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else if (INTERMEDIATE_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return INTERMEDIATE_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else {
					throw new ResolveException("Exception");
				}
			}
		};
		
		// Test the chain retriever
		Constraints constraints = new Constraints(0);
		assertEquals(0, constraints.getMaxPathLength());
		
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever);
		chainRetriever.initWithTrustAnchorEntityIDs(Collections.singleton(new EntityID(ANCHOR_ISSUER)), TrustChainResolveSettings.DEFAULT);
		
		TrustChainSet trustChains = chainRetriever.retrieve(new EntityID(OP_ISSUER), EntityType.OPENID_PROVIDER);
		assertTrue(trustChains.isEmpty());
		
		ResolveException resolveException = (ResolveException)chainRetriever.getCollectedExceptions().get(0);
		assertEquals("Reached max number of intermediates in chain at " + INTERMEDIATE_ISSUER, resolveException.getMessage());
		assertEquals(1, chainRetriever.getCollectedExceptions().size());
	}
	
	
	public void testResolve_withExcludedConstraint()
		throws Exception {
		
		EntityStatementRetriever retriever = new EntityStatementRetriever() {
			@Override
			public EntityConfiguration fetchEntityConfiguration(final EntityID target) throws ResolveException {
				if (OP_ISSUER.getValue().equals(target.getValue())) {
					return OP_EC;
				} else if (INTERMEDIATE_ISSUER.getValue().equals(target.getValue())) {
					return INTERMEDIATE_EC;
				} else if (ANCHOR_ISSUER.getValue().equals(target.getValue())) {
					return ANCHOR_EC;
				} else {
					throw new ResolveException("Invalid target");
				}
			}
			
			
			@Override
			public SubordinateStatement fetchSubordinateStatement(final URI fetchEndpoint, final EntityID subject) throws ResolveException {
				if (ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (INTERMEDIATE_ISSUER.getValue().equals(subject.getValue())) {
						return ANCHOR_SS_ABOUT_INTERMEDIATE;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else if (INTERMEDIATE_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return INTERMEDIATE_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				} else {
					throw new ResolveException("Exception");
				}
			}
		};
		
		// Test the chain retriever
		List<EntityIDMatch> excluded = Collections.singletonList((EntityIDMatch) new EntityIDExactMatch(new EntityID(INTERMEDIATE_ISSUER.getValue())));
		NamingConstraints namingConstraints = new NamingConstraints(null, excluded);
		Constraints constraints = new Constraints(-1, namingConstraints, null);
		
		assertEquals(-1, constraints.getMaxPathLength());
		assertNull(constraints.getNamingConstraints().getPermittedEntityIDs());
		assertEquals(excluded, constraints.getNamingConstraints().getExcludedEntityIDs());
		
		DefaultTrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(retriever);
		chainRetriever.initWithTrustAnchorEntityIDs(Collections.singleton(new EntityID(ANCHOR_ISSUER)), TrustChainResolveSettings.DEFAULT);
		
		TrustChainSet trustChains = chainRetriever.retrieve(new EntityID(OP_ISSUER), EntityType.OPENID_PROVIDER);
		assertTrue(trustChains.isEmpty());
		
		ResolveException resolveException = (ResolveException)chainRetriever.getCollectedExceptions().get(0);
		assertEquals("Reached authority which isn't permitted according to constraints: " + INTERMEDIATE_ISSUER, resolveException.getMessage());
		assertEquals(1, chainRetriever.getCollectedExceptions().size());
	}
}
