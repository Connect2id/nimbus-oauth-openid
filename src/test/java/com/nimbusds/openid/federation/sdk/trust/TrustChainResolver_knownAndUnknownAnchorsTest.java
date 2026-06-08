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
import junit.framework.TestCase;

import java.net.URI;
import java.util.Collections;
import java.util.Date;


public class TrustChainResolver_knownAndUnknownAnchorsTest extends TestCase {
	
	// Known anchor
	private static final Issuer ANCHOR_ISSUER = new Issuer("https://federation.com");
	
	private static final URI ANCHOR_FEDERATION_API_URI = URI.create(ANCHOR_ISSUER + "/api");
	
	private static final JWKSet ANCHOR_JWK_SET;
	
	private static final EntityConfigurationClaimsSet ANCHOR_EC_CLAIMS;
	
	private static final EntityConfiguration ANCHOR_EC;
	
	// Unknown anchor
	private static final Issuer UNKNOWN_ANCHOR_ISSUER = new Issuer("https://unknown.federation.com");
	
	private static final URI UNKNOWN_ANCHOR_FEDERATION_API_URI = URI.create(ANCHOR_ISSUER + "/api");
	
	private static final JWKSet UNKNOWN_ANCHOR_JWK_SET;
	
	// Leaf
	private static final Issuer OP_ISSUER = new Issuer("https://c2id.com");
	
	private static final JWKSet OP_JWK_SET;
	
	private static final OIDCProviderMetadata OP_METADATA;
	
	private static final EntityConfigurationClaimsSet OP_EC_CLAIMS;
	
	private static final EntityConfiguration OP_EC;
	
	private static final SubordinateStatementClaimsSet ANCHOR_SS_ABOUT_OP_CLAIMS;
	
	private static final SubordinateStatement ANCHOR_SS_ABOUT_OP;
	
	private static final SubordinateStatementClaimsSet UNKNOWN_ANCHOR_SS_ABOUT_OP_CLAIMS;
	
	private static final SubordinateStatement UNKNOWN_ANCHOR_SS_ABOUT_OP;
	
	
	static {
		try {
			long nowTs = DateUtils.toSecondsSinceEpoch(new Date());
			
			ANCHOR_JWK_SET = new JWKSet(
				new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("a1")
					.generate()
			);
			
			UNKNOWN_ANCHOR_JWK_SET = new JWKSet(
				new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyID("u1")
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
			UNKNOWN_ANCHOR_SS_ABOUT_OP_CLAIMS = new SubordinateStatementClaimsSet(
				UNKNOWN_ANCHOR_ISSUER,
				new Subject(OP_ISSUER.getValue()),
				DateUtils.fromSecondsSinceEpoch(nowTs),
				DateUtils.fromSecondsSinceEpoch(nowTs + 3600),
				OP_JWK_SET.toPublicJWKSet());
			
			ANCHOR_SS_ABOUT_OP = SubordinateStatement.sign(ANCHOR_SS_ABOUT_OP_CLAIMS, ANCHOR_JWK_SET.getKeyByKeyId("a1"));
			UNKNOWN_ANCHOR_SS_ABOUT_OP = SubordinateStatement.sign(UNKNOWN_ANCHOR_SS_ABOUT_OP_CLAIMS, UNKNOWN_ANCHOR_JWK_SET.getKeyByKeyId("u1"));
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}
	
	
	public void testResolve()
		throws Exception {
		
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
				if (UNKNOWN_ANCHOR_FEDERATION_API_URI.equals(fetchEndpoint)) {
					if (OP_ISSUER.getValue().equals(subject.getValue())) {
						return UNKNOWN_ANCHOR_SS_ABOUT_OP;
					}
					throw new ResolveException("Unknown subject: " + subject);
				}
				throw new ResolveException("Exception");
			}
		};
		
		// Test the retriever
		DefaultTrustChainRetriever retriever = new DefaultTrustChainRetriever(statementRetriever);
		retriever.initWithTrustAnchorEntityIDs(Collections.singleton(new EntityID("https://federation.com")), TrustChainResolveSettings.DEFAULT);
		
		TrustChainSet trustChains = retriever.retrieve(new EntityID(OP_ISSUER), EntityType.OPENID_PROVIDER);
		
		assertEquals(1, trustChains.size());
		
		TrustChain chain = trustChains.getShortest();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
		
		assertTrue(retriever.getCollectedExceptions().isEmpty());
		
		// Test the resolver
		TrustChainResolver resolver = new TrustChainResolver(
			Collections.singletonMap(new EntityID("https://federation.com"), ANCHOR_JWK_SET),
			Constraints.NONE,
			statementRetriever);
		
		TrustChainSet resolvedChains = resolver.resolveTrustChains(new EntityID(OP_ISSUER));
		
		assertEquals(1, trustChains.size());
		
		chain = resolvedChains.getShortest();
		
		assertEquals(OP_EC, chain.getSubjectEntityConfiguration());
		assertEquals(ANCHOR_SS_ABOUT_OP, chain.getSubordinateStatements().get(0));
		assertEquals(1, chain.getSubordinateStatements().size());
	}
}
