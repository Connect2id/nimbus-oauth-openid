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
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.constraints.AllowedEntityTypes;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import com.nimbusds.openid.federation.sdk.policy.constraints.EntityIDExactMatch;
import com.nimbusds.openid.federation.sdk.policy.constraints.NamingConstraints;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataParameterPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.AddOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.DefaultOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.OneOfOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.SubsetOfOperator;
import net.minidev.json.JSONObject;
import org.junit.Test;

import java.net.URI;
import java.util.*;

import static org.junit.Assert.*;


public class TrustChainTest {
	
	
	public static final EntityID ANCHOR_ID = new EntityID("https://federation.example.com");
	
	public static final RSAKey ANCHOR_RSA_JWK;
	
	public static final JWKSet ANCHOR_JWK_SET;

	public static final FederationEntityMetadata ANCHOR_METADATA;
	
	public static final EntityID INTERMEDIATE_ID = new EntityID("https://some-org.example.com");
	
	public static final RSAKey INTERMEDIATE_RSA_JWK;
	
	public static final JWKSet INTERMEDIATE_JWK_SET;

	public static final FederationEntityMetadata INTERMEDIATE_METADATA;

	public static final EntityID OP_ID = new EntityID("https://op.c2id.com");

	public static final RSAKey OP_RSA_JWK;
	
	public static final JWKSet OP_JWK_SET;
	
	public static final OIDCProviderMetadata OP_METADATA;
	
	
	
	static {
		try {
			// Trust anchor
			ANCHOR_RSA_JWK = new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate();
			ANCHOR_JWK_SET = new JWKSet(ANCHOR_RSA_JWK.toPublicJWK());
			
			// Intermediate
			INTERMEDIATE_RSA_JWK = new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate();
			INTERMEDIATE_JWK_SET = new JWKSet(INTERMEDIATE_RSA_JWK.toPublicJWK());
			
			// OP
			OP_RSA_JWK = new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate();
			OP_JWK_SET = new JWKSet(OP_RSA_JWK.toPublicJWK());
			
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}

		ANCHOR_METADATA = new FederationEntityMetadata();
		ANCHOR_METADATA.setFetchEndpointURI(URI.create(ANCHOR_ID + "/api/fetch"));
		ANCHOR_METADATA.setListEndpointURI(URI.create(ANCHOR_ID + "/api/list"));

		INTERMEDIATE_METADATA = new FederationEntityMetadata();
		INTERMEDIATE_METADATA.setFetchEndpointURI(URI.create(INTERMEDIATE_ID + "/api/fetch"));
		INTERMEDIATE_METADATA.setListEndpointURI(URI.create(INTERMEDIATE_ID + "/api/list"));
		
		OP_METADATA = new OIDCProviderMetadata(
			new Issuer(OP_ID),
			Collections.singletonList(SubjectType.PAIRWISE),
			URI.create("https://op.c2id.com/jwks.json"));
		OP_METADATA.setAuthorizationEndpointURI(URI.create("https://op.c2id.com/login"));
		OP_METADATA.setTokenEndpointURI(URI.create("https://op.c2id.com/token"));
		OP_METADATA.applyDefaults();
	}
	
	
	public static EntityStatementClaimsSet createClaimsSetForOP(final Issuer iss,
	                                                            final Subject sub,
	                                                            final boolean includeMetadata) {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
		Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

		EntityStatementClaimsSet claimsSet;
		if (iss.getValue().equals(sub.getValue())) {
			claimsSet = new EntityConfigurationClaimsSet(
				new EntityID(iss),
				iat,
				exp,
				OP_JWK_SET);
		} else {
			claimsSet = new SubordinateStatementClaimsSet(
				iss,
				sub,
				iat,
				exp,
				OP_JWK_SET);
		}
		if (includeMetadata) {
			claimsSet.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
		}
		return claimsSet;
	}
	
	
	public static EntityConfigurationClaimsSet createClaimsSetForOP() {
		
		return (EntityConfigurationClaimsSet) createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true);
	}
	
	
	public static EntityStatementClaimsSet createClaimsSetForIntermediate(final Issuer iss,
									      final Subject sub,
									      final boolean includeMetadata) {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
		Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

		EntityStatementClaimsSet claimsSet;
		if (iss.getValue().equals(sub.getValue())) {
			claimsSet = new EntityConfigurationClaimsSet(
				new EntityID(iss),
				iat,
				exp,
				INTERMEDIATE_JWK_SET);
		} else {
			claimsSet = new SubordinateStatementClaimsSet(
				iss,
				sub,
				iat,
				exp,
				INTERMEDIATE_JWK_SET);
		}
		
		if (includeMetadata) {
			claimsSet.setMetadata(EntityType.FEDERATION_ENTITY, INTERMEDIATE_METADATA.toJSONObject());
		}
		
		return claimsSet;
	}
	
	
	public static EntityConfigurationClaimsSet createClaimsSetForAnchor() {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
		Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);
		
		EntityConfigurationClaimsSet ecClaimsSet = new EntityConfigurationClaimsSet(
			ANCHOR_ID,
			iat,
			exp,
			ANCHOR_JWK_SET.toPublicJWKSet()
		);
		ecClaimsSet.setMetadata(EntityType.FEDERATION_ENTITY, ANCHOR_METADATA.toJSONObject());
		return ecClaimsSet;
	}


	public static TrustChain createSampleTrustChain() {

		try {
			EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
			SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
			SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
			List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
			return new TrustChain(leafEC, subordinateStatements);
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}


	@Test
	public void testConstants() {

		assertEquals("application/trust-chain+json", TrustChain.CONTENT_TYPE.toString());
	}


	// Anchor -> OP
        @Test
        public void testMinimal() throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		assertNull(trustChain.getTrustAnchorConfiguration());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		trustChain.verifySignatures(ANCHOR_JWK_SET);
		
		// Iterator from leaf
		Iterator<EntityStatement> it = trustChain.iteratorFromSubject();
		
		assertTrue(it.hasNext());
		assertEquals(leafEC, it.next());
		
		assertTrue(it.hasNext());
		assertEquals(anchorStmtAboutLeaf, it.next());
		
		assertFalse(it.hasNext());
		assertNull(it.next());
		
		assertEquals(1, trustChain.length());
		
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).getMetadataParameterPolicies().isEmpty());
		
		// Serialise and parse
		List<String> serializedJWTs = trustChain.toSerializedJWTs();
		assertEquals(2, serializedJWTs.size());
		trustChain = TrustChain.parseSerialized(serializedJWTs);
		assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
		assertEquals(anchorClaimsAboutLeaf, trustChain.getSubordinateStatements().get(0).getClaimsSet());
		assertNull(trustChain.getTrustAnchorConfiguration());
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		trustChain.verifySignatures(ANCHOR_JWK_SET);
	}
	
	
	// Anchor -> Intermediate -> OP
        @Test
        public void testWithIntermediate() throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		assertNull(trustChain.getTrustAnchorConfiguration());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		trustChain.verifySignatures(ANCHOR_JWK_SET);
		
		assertNotNull(trustChain.resolveExpirationTime());
		
		// Iterator from leaf
		Iterator<EntityStatement> it = trustChain.iteratorFromSubject();
		
		assertTrue(it.hasNext());
		assertEquals(leafEC, it.next());
		
		assertTrue(it.hasNext());
		assertEquals(intStmtAboutLeaf, it.next());
		
		assertTrue(it.hasNext());
		assertEquals(anchorStmtAboutInt, it.next());
		
		assertFalse(it.hasNext());
		assertNull(it.next());
		
		assertEquals(2, trustChain.length());
		
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).getMetadataParameterPolicies().isEmpty());
		
		// Serialise and parse
		List<String> serializedJWTs = trustChain.toSerializedJWTs();
		assertEquals(3, serializedJWTs.size());
		trustChain = TrustChain.parseSerialized(serializedJWTs);
		assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
		assertEquals(intClaimsAboutLeaf, trustChain.getSubordinateStatements().get(0).getClaimsSet());
		assertEquals(anchorClaimsAboutInt, trustChain.getSubordinateStatements().get(1).getClaimsSet());
		assertNull(trustChain.getTrustAnchorConfiguration());
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		trustChain.verifySignatures(ANCHOR_JWK_SET);
	}
	
	
	// Anchor -> Intermediate -> OP
        @Test
        public void testWithIntermediate_withConstraints() throws Exception {

		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);

		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		NamingConstraints namingConstraints = new NamingConstraints(
			Arrays.asList(new EntityIDExactMatch(INTERMEDIATE_ID), new EntityIDExactMatch(OP_ID)),
			Collections.singletonList(new EntityIDExactMatch(new EntityID("https://notallowed.com")))
		);
		AllowedEntityTypes entityTypeConstraint = new AllowedEntityTypes(Collections.singleton(EntityType.OPENID_PROVIDER));
		Constraints constraints = new Constraints(1, namingConstraints, entityTypeConstraint);
		anchorClaimsAboutInt.setConstraints(constraints);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);

		List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		assertNull(trustChain.getTrustAnchorConfiguration());

		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

		trustChain.verifySignatures(ANCHOR_JWK_SET);

		assertNotNull(trustChain.resolveExpirationTime());

		// Iterator from leaf
		Iterator<EntityStatement> it = trustChain.iteratorFromSubject();

		assertTrue(it.hasNext());
		assertEquals(leafEC, it.next());

		assertTrue(it.hasNext());
		assertEquals(intStmtAboutLeaf, it.next());

		assertTrue(it.hasNext());
		assertEquals(anchorStmtAboutInt, it.next());

		assertFalse(it.hasNext());
		assertNull(it.next());

		assertEquals(2, trustChain.length());

		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).getMetadataParameterPolicies().isEmpty());

		// Serialise and parse
		List<String> serializedJWTs = trustChain.toSerializedJWTs();
		assertEquals(3, serializedJWTs.size());
		trustChain = TrustChain.parseSerialized(serializedJWTs);
		assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
		assertEquals(intClaimsAboutLeaf, trustChain.getSubordinateStatements().get(0).getClaimsSet());
		assertEquals(anchorClaimsAboutInt.toJWTClaimsSet(), trustChain.getSubordinateStatements().get(1).getClaimsSet().toJWTClaimsSet());
		assertNull(trustChain.getTrustAnchorConfiguration());
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		trustChain.verifySignatures(ANCHOR_JWK_SET);
	}


	// Anchor -> OP
        @Test
        public void testMinimal_withAnchorEC() throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		EntityConfigurationClaimsSet anchorClaims = createClaimsSetForAnchor();
		EntityConfiguration anchorEC = EntityConfiguration.sign(anchorClaims, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		trustChain.verifySignatures(ANCHOR_JWK_SET);
		
		// Iterator from leaf
		Iterator<EntityStatement> it = trustChain.iteratorFromSubject();
		
		assertTrue(it.hasNext());
		assertEquals(leafEC, it.next());
		
		assertTrue(it.hasNext());
		assertEquals(anchorStmtAboutLeaf, it.next());

		assertTrue(it.hasNext());
		assertEquals(anchorEC, it.next());

		assertFalse(it.hasNext());
		assertNull(it.next());
		
		assertEquals(1, trustChain.length());
		
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).getMetadataParameterPolicies().isEmpty());
		
		// Serialise and parse
		List<String> serializedJWTs = trustChain.toSerializedJWTs();
		assertEquals(3, serializedJWTs.size());
		trustChain = TrustChain.parseSerialized(serializedJWTs);
		assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
		assertEquals(anchorClaimsAboutLeaf, trustChain.getSubordinateStatements().get(0).getClaimsSet());
		assertEquals(anchorClaims, trustChain.getTrustAnchorConfiguration().getClaimsSet());
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		trustChain.verifySignatures(ANCHOR_JWK_SET);
	}
	
	
	// Anchor -> Intermediate -> OP
        @Test
        public void testWithIntermediate_withAnchorEC() throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		EntityConfigurationClaimsSet anchorClaims = createClaimsSetForAnchor();
		EntityConfiguration anchorEC = EntityConfiguration.sign(anchorClaims, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		trustChain.verifySignatures(ANCHOR_JWK_SET);
		
		assertNotNull(trustChain.resolveExpirationTime());
		
		// Iterator from leaf
		Iterator<EntityStatement> it = trustChain.iteratorFromSubject();
		
		assertTrue(it.hasNext());
		assertEquals(leafEC, it.next());
		
		assertTrue(it.hasNext());
		assertEquals(intStmtAboutLeaf, it.next());
		
		assertTrue(it.hasNext());
		assertEquals(anchorStmtAboutInt, it.next());

		assertTrue(it.hasNext());
		assertEquals(anchorEC, it.next());

		assertFalse(it.hasNext());
		assertNull(it.next());
		
		assertEquals(2, trustChain.length());
		
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).getMetadataParameterPolicies().isEmpty());
		
		// Serialise and parse
		List<String> serializedJWTs = trustChain.toSerializedJWTs();
		assertEquals(4, serializedJWTs.size());
		trustChain = TrustChain.parseSerialized(serializedJWTs);
		assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
		assertEquals(intClaimsAboutLeaf, trustChain.getSubordinateStatements().get(0).getClaimsSet());
		assertEquals(anchorClaimsAboutInt, trustChain.getSubordinateStatements().get(1).getClaimsSet());
		assertEquals(anchorClaims, trustChain.getTrustAnchorConfiguration().getClaimsSet());
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		trustChain.verifySignatures(ANCHOR_JWK_SET);
	}


        @Test
        public void testMinimal_resolveExpirationTime() throws Exception {
		
		Date now = DateUtils.nowWithSecondsPrecision();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date nearestExp = DateUtils.fromSecondsSinceEpoch(nowTS + 10);
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		// Override exp
		anchorClaimsAboutLeaf = new SubordinateStatementClaimsSet(
			new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
				.expirationTime(nearestExp)
				.build());
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(nearestExp, trustChain.resolveExpirationTime());

		assertTrue(trustChain.isExpired(DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) + 1000)));
		assertFalse(trustChain.isExpired(DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) - 1000)));
	}


        @Test
        public void testWithIntermediate_resolveExpirationTime() throws Exception {

		Date now = DateUtils.nowWithSecondsPrecision();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date nearestExp = DateUtils.fromSecondsSinceEpoch(nowTS + 10);
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		// Override exp
		intClaimsAboutLeaf = new SubordinateStatementClaimsSet(
			new JWTClaimsSet.Builder(intClaimsAboutLeaf.toJWTClaimsSet())
				.expirationTime(nearestExp)
				.build());
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(nearestExp, trustChain.resolveExpirationTime());

		assertTrue(trustChain.isExpired(DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) + 1000)));
		assertFalse(trustChain.isExpired(DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) - 1000)));
	}


        @Test(expected = NullPointerException.class)
        public void testConstructor_nullLeaf() throws JOSEException {
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);

		// Throws NPE
		new TrustChain(null, subordinateStatements);
	}


        @Test
        public void testConstructor_nullSuperiors() throws JOSEException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		try {
			new TrustChain(leafEC, null);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("There must be at least one subordinate statement", e.getMessage());
		}
	}


        @Test
        public void testConstructor_emptySuperiors() throws JOSEException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		try {
			new TrustChain(leafEC, Collections.<SubordinateStatement>emptyList());
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("There must be at least one subordinate statement", e.getMessage());
		}
	}


        @Test
        public void testConstructor_brokenSubIssChain() throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		
		// Replace sub with another
		anchorClaimsAboutLeaf = new SubordinateStatementClaimsSet(
			new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
				.subject("https://invalid-subject.example.com")
				.build());
		
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		try {
			new TrustChain(leafEC, subordinateStatements);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Broken subject - issuer chain", e.getMessage());
		}
	}


        @Test
        public void testConstructor_illegalTrustAnchorConfig() throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		try {
			new TrustChain(leafEC, subordinateStatements, leafEC); // leaf instead of anchor
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Broken subject - issuer chain", e.getMessage());
		}
	}


        @Test
        public void testConstructor_withIntermediate_violatedMaxPathLength() throws Exception {

		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);

		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		Constraints constraints = new Constraints(0);
		anchorClaimsAboutInt.setConstraints(constraints);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);

		List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);

		try {
			new TrustChain(leafEC, subordinateStatements);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Violated max_path_length constraint", e.getMessage());
		}
	}


        @Test
        public void testConstructor_withIntermediate_violatedEntityTypeConstraint() throws Exception {

		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);

		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		AllowedEntityTypes entityTypeConstraint = new AllowedEntityTypes(Collections.singleton(EntityType.OAUTH_RESOURCE));
		Constraints constraints = new Constraints(-1, null, entityTypeConstraint);
		anchorClaimsAboutInt.setConstraints(constraints);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);

		List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);

		try {
			new TrustChain(leafEC, subordinateStatements);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Violated allowed_entity_types constraint", e.getMessage());
		}
	}


        @Test
        public void testVerifySignature_invalidLeafSignature()
		throws Exception {
		
		EntityStatementClaimsSet leafClaims = createClaimsSetForOP();
		
		RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(OP_RSA_JWK.getKeyID()).generate();
		
		SignedJWT leafJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256)
				.type(EntityStatement.JOSE_OBJECT_TYPE)
				.keyID(invalidKey.getKeyID())
				.build(),
			leafClaims.toJWTClaimsSet());
		leafJWT.sign(new RSASSASigner(invalidKey));
		
		EntityConfiguration leafEC = EntityConfiguration.parse(leafJWT);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Invalid subject entity configuration: JWT rejected: Invalid signature", e.getMessage());
		}
	}


        @Test
        public void testVerifySignature_invalidAnchorSignature()
		throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		
		RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(ANCHOR_RSA_JWK.getKeyID()).generate();
		
		SignedJWT anchorJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256)
				.type(EntityStatement.JOSE_OBJECT_TYPE)
				.keyID(invalidKey.getKeyID())
				.build(),
			anchorClaimsAboutLeaf.toJWTClaimsSet());
		anchorJWT.sign(new RSASSASigner(invalidKey));
		
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.parse(anchorJWT);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Invalid entity statement from https://federation.example.com: JWT rejected: Invalid signature", e.getMessage());
		}
	}


        @Test
        public void testVerifySignature_invalidAnchorConfigSignature()
		throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaims = createClaimsSetForAnchor();
		RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(ANCHOR_RSA_JWK.getKeyID()).generate();
		SignedJWT anchorJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256)
				.type(EntityStatement.JOSE_OBJECT_TYPE)
				.keyID(invalidKey.getKeyID())
				.build(),
			anchorClaims.toJWTClaimsSet());
		anchorJWT.sign(new RSASSASigner(invalidKey));
		EntityConfiguration anchorEC = EntityConfiguration.parse(anchorJWT);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Invalid trust anchor entity configuration: JWT rejected: Invalid signature", e.getMessage());
		}
	}


        @Test
        public void testVerifySignature_anchorKeyNotFoundInItsConfig()
		throws Exception {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		RSAKey newAnchorKey = new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate();
		EntityConfigurationClaimsSet anchorClaims = createClaimsSetForAnchor();
		anchorClaims = new EntityConfigurationClaimsSet(
			anchorClaims.getSubject(),
			anchorClaims.getIssueTime(),
			anchorClaims.getExpirationTime(),
			new JWKSet(newAnchorKey).toPublicJWKSet()
		);
		anchorClaims.setMetadata(EntityType.FEDERATION_ENTITY, ANCHOR_METADATA.toJSONObject());
		EntityConfiguration anchorEC = EntityConfiguration.sign(anchorClaims, newAnchorKey);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Signing JWK with thumbprint " + ANCHOR_RSA_JWK.computeThumbprint() + " not found in trust anchor entity configuration", e.getMessage());
		}
	}
	
	
	// Anchor -> OP
        @Test
        public void testMinimal_signingJWKNotRegisteredWithAnchor() throws JOSEException, ParseException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		// Replace the signing JWK with some other key
		JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
			.claim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, new JWKSet(new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate()).toJSONObject())
			.build();
		anchorClaimsAboutLeaf = new SubordinateStatementClaimsSet(jwtClaimsSet);
		
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Signing JWK with thumbprint " + OP_RSA_JWK.computeThumbprint() + " not found in subordinate statement issued by https://federation.example.com", e.getMessage());
		}
	}


        @Test
        public void testResolveMetadataPolicy_simple() throws JOSEException, BadJOSEException, PolicyViolationException {
		
		// Leaf OP self
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		// Anchor about OP
		SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		
		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure(Collections.singletonList("ES256"));
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
		MetadataParameterPolicy idTokenJWSAlgSupportPolicy = new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, subsetOf));
		MetadataPolicy opMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgSupportPolicy));

		defaultOp = new DefaultOperator();
		defaultOp.configure("ES256");
		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
		MetadataParameterPolicy idTokenJWSAlgPolicy = new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, oneOf));
		MetadataPolicy rpMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgPolicy));

		JSONObject metadataPolicyJSONObject = new JSONObject();
		metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());
		metadataPolicyJSONObject.put("openid_relying_party", rpMetadataPolicy.toJSONObject());
		
		//   "metadata_policy": {
		//    "openid_provider": {
		//      "id_token_signing_alg_values_supported": {
		//        "default": [
		//          "ES256"
		//        ],
		//        "subset_of": [
		//          "ES256",
		//          "ES384",
		//          "ES512"
		//        ]
		//      }
		//    },
		//    "openid_relying_party": {
		//      "id_token_signed_response_alg": {
		//        "default": "ES256",
		//        "one_of": [
		//          "ES256",
		//          "ES384",
		//          "ES512"
		//        ]
		//      }
		//    }
		//  },
		
		anchorClaimsAboutLeaf.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME, metadataPolicyJSONObject);
		SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		trustChain.verifySignatures(ANCHOR_JWK_SET);
		
		assertEquals(opMetadataPolicy.toJSONObject(), trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());
		assertEquals(rpMetadataPolicy.toJSONObject(), trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).toJSONObject());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.FEDERATION_ENTITY).toJSONObject().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_AUTHORIZATION_SERVER).toJSONObject().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_CLIENT).toJSONObject().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_RESOURCE).toJSONObject().isEmpty());
	}


        @Test
        public void testResolveMetadataPolicy_withIntermediate() throws JOSEException, BadJOSEException, PolicyViolationException, ParseException {
		
		// Leaf OP about self
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		// Intermediate about OP
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);

		DefaultOperator defaultOp = new DefaultOperator();
		defaultOp.configure(Collections.singletonList("ES256"));
		SubsetOfOperator subsetOf = new SubsetOfOperator();
		subsetOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
		MetadataParameterPolicy idTokenJWSAlgSupportPolicy = new MetadataParameterPolicy("id_token_signing_alg_values_supported", Arrays.asList((Operator) defaultOp, subsetOf));
		MetadataPolicy opMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgSupportPolicy));

		defaultOp = new DefaultOperator();
		defaultOp.configure("ES256");
		OneOfOperator oneOf = new OneOfOperator();
		oneOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
		MetadataParameterPolicy idTokenJWSAlgPolicy = new MetadataParameterPolicy("id_token_signed_response_alg", Arrays.asList((Operator) defaultOp, oneOf));
		MetadataPolicy rpMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgPolicy));
		
		
		JSONObject metadataPolicyJSONObject = new JSONObject();
		metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());
		metadataPolicyJSONObject.put("openid_relying_party", rpMetadataPolicy.toJSONObject());
		
		//   "metadata_policy": {
		//    "openid_provider": {
		//      "id_token_signing_alg_values_supported": {
		//        "default": [
		//          "ES256"
		//        ],
		//        "subset_of": [
		//          "ES256",
		//          "ES384",
		//          "ES512"
		//        ]
		//      }
		//    },
		//    "openid_relying_party": {
		//      "id_token_signed_response_alg": {
		//        "default": "ES256",
		//        "one_of": [
		//          "ES256",
		//          "ES384",
		//          "ES512"
		//        ]
		//      }
		//    }
		//  },
		
		intClaimsAboutLeaf.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME, metadataPolicyJSONObject);
		
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		
		AddOperator add = new AddOperator();
		add.configure(Collections.singletonList("support@federation.example.com"));
		MetadataParameterPolicy contactsPolicy = new MetadataParameterPolicy("contacts", add);
		opMetadataPolicy = new MetadataPolicy(Collections.singleton(contactsPolicy));

		metadataPolicyJSONObject = new JSONObject();
		metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());
		
		// {
		//  "openid_provider": {
		//    "contacts": {
		//      "add": ["support@federation.example.com"]
		//    }
		//  }
		//}
		
		anchorClaimsAboutInt.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME, metadataPolicyJSONObject);
		
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		trustChain.verifySignatures(ANCHOR_JWK_SET);
		
		String expectedCombinedOPMetadataPolicyJSON =
			"{" +
			"  \"id_token_signing_alg_values_supported\": {" +
			"    \"default\": [" +
			"      \"ES256\"" +
			"    ]," +
			"    \"subset_of\": [" +
			"      \"ES256\"," +
			"      \"ES384\"," +
			"      \"ES512\"" +
			"    ]" +
			"  }," +
			"  \"contacts\": {" +
			"    \"add\": [\"support@federation.example.com\"]" +
			"  }" +
			"}";
		
		assertEquals(JSONObjectUtils.parse(expectedCombinedOPMetadataPolicyJSON), trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());
		assertEquals(rpMetadataPolicy.toJSONObject(), trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).toJSONObject());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.FEDERATION_ENTITY).toJSONObject().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_AUTHORIZATION_SERVER).toJSONObject().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_CLIENT).toJSONObject().isEmpty());
		assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_RESOURCE).toJSONObject().isEmpty());
	}


        @Test(expected = NullPointerException.class)
        public void testParseJWTs_null() throws ParseException {

		TrustChain.parse(null);
	}


        @Test(expected = NullPointerException.class)
        public void testParseSerializedJWTs_null() throws ParseException {

		TrustChain.parseSerialized(null);
	}


        @Test
        public void testParseJWTs_empty() {
		try {
			TrustChain.parse(Collections.<SignedJWT>emptyList());
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal trust chain: There must be at least 2 statement JWTs", e.getMessage());
		}
	}


        @Test
        public void testParseJWTs_entityConfigOnly() throws JOSEException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		try {
			TrustChain.parse(Collections.singletonList(leafEC.getSignedJWT()));
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal trust chain: There must be at least 2 statement JWTs", e.getMessage());
		}
	}


        @Test
        public void testParseSerializedJWTs_illegalJWTs() {
		
		try {
			TrustChain.parseSerialized(Arrays.asList("abc.def.ghi", "111.222.333"));
			fail();
		} catch (ParseException e) {
			assertEquals("Invalid JWT in trust chain: Invalid JWS header: Invalid JSON object", e.getMessage());
		}
	}


        @Test
        public void testParseJWTs_illegalOrderOfStatements_leafNotFirst() throws JOSEException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		try {
			TrustChain.parseSerialized(Arrays.asList(
				anchorStmtAboutInt.getSignedJWT().serialize(),
				intStmtAboutLeaf.getSignedJWT().serialize(),
				leafEC.getSignedJWT().serialize()));
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal trust chain: Illegal entity configuration: Entity configuration iss must be equal to sub", e.getMessage());
		}
	}


        @Test
        public void testParseJWTs_illegalOrderOfStatements_superiorChainBroken() throws JOSEException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(INTERMEDIATE_ID), new Subject("https://xxx.exmaple.com"), false);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		try {
			TrustChain.parseSerialized(Arrays.asList(
				leafEC.getSignedJWT().serialize(),
				anchorStmtAboutInt.getSignedJWT().serialize(),
				intStmtAboutLeaf.getSignedJWT().serialize()));
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
		}
	}


        @Test
        public void testParseJWTs_illegalOrderOfStatements_illegalAnchorConfig() throws JOSEException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		try {
			TrustChain.parseSerialized(Arrays.asList(
				leafEC.getSignedJWT().serialize(),
				anchorStmtAboutInt.getSignedJWT().serialize(),
				intStmtAboutLeaf.getSignedJWT().serialize(),
				intStmtAboutLeaf.getSignedJWT().serialize() // repeat
				));
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
		}
	}


        @Test
        public void testParseJWTs_ignoreNullsInList() throws JOSEException, ParseException, BadJOSEException {
		
		EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		SubordinateStatementClaimsSet intClaimsAboutLeaf = (SubordinateStatementClaimsSet) createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		SubordinateStatement intStmtAboutLeaf = SubordinateStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet) createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		SubordinateStatement anchorStmtAboutInt = SubordinateStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		TrustChain trustChain = TrustChain.parseSerialized(Arrays.asList(
			leafEC.getSignedJWT().serialize(),
			null,
			intStmtAboutLeaf.getSignedJWT().serialize(),
			null,
			anchorStmtAboutInt.getSignedJWT().serialize()
		));
		
		assertEquals(2, trustChain.length());
		
		trustChain.verifySignatures(ANCHOR_JWK_SET);
	}
}
