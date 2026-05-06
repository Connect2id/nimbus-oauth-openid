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
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.constraints.*;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataParameterPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.AddOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.DefaultOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.OneOfOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.SubsetOfOperator;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;


public class TrustChainTest extends TestCase {
	
	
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
		ANCHOR_METADATA.setFederationFetchEndpointURI(URI.create(ANCHOR_ID + "/api/fetch"));
		ANCHOR_METADATA.setFederationListEndpointURI(URI.create(ANCHOR_ID + "/api/list"));

		INTERMEDIATE_METADATA = new FederationEntityMetadata();
		INTERMEDIATE_METADATA.setFederationFetchEndpointURI(URI.create(INTERMEDIATE_ID + "/api/fetch"));
		INTERMEDIATE_METADATA.setFederationListEndpointURI(URI.create(INTERMEDIATE_ID + "/api/list"));
		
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
		
		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(
			new EntityID(iss),
			new EntityID(sub),
			iat,
			exp,
			OP_JWK_SET);
		if (includeMetadata) {
			claimsSet.setOPMetadata(OP_METADATA);
		}
		return claimsSet;
	}
	
	
	public static EntityStatementClaimsSet createClaimsSetForOP() {
		
		return createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true);
	}
	
	
	public static EntityStatementClaimsSet createClaimsSetForIntermediate(final Issuer iss,
									      final Subject sub,
									      final boolean includeMetadata) {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
		Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(
			iss,
			sub,
			iat,
			exp,
			INTERMEDIATE_JWK_SET);
		
		if (includeMetadata) {
			claimsSet.setFederationEntityMetadata(INTERMEDIATE_METADATA);
		}
		
		return claimsSet;
	}
	
	
	public static EntityStatementClaimsSet createClaimsSetForAnchor() {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
		Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);
		
		EntityStatementClaimsSet ecClaimsSet = new EntityStatementClaimsSet(
			ANCHOR_ID,
			ANCHOR_ID,
			iat,
			exp,
			ANCHOR_JWK_SET
		);
		ecClaimsSet.setFederationEntityMetadata(ANCHOR_METADATA);
		return ecClaimsSet;
	}
	
	
	// Anchor -> OP
	public void testMinimal() throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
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
	public void testWithIntermediate() throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true), OP_RSA_JWK);
		
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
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
	public void testWithIntermediate_withConstraints() throws Exception {

		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true), OP_RSA_JWK);

		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		NamingConstraints namingConstraints = new NamingConstraints(
			Collections.singletonList((EntityIDMatch) new EntityIDExactMatch(OP_ID)),
			null
		);
		AllowedEntityTypes entityTypeConstraint = new AllowedEntityTypes(Collections.singleton(EntityType.OPENID_PROVIDER));
		Constraints constraints = new Constraints(1, namingConstraints, entityTypeConstraint);
		anchorClaimsAboutInt.setConstraints(constraints);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);

		List<EntityStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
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
	public void testMinimal_withAnchorEC() throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaims = createClaimsSetForAnchor();
		EntityStatement anchorEC = EntityStatement.sign(anchorClaims, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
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
	public void testWithIntermediate_withAnchorEC() throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaims = createClaimsSetForAnchor();
		EntityStatement anchorEC = EntityStatement.sign(anchorClaims, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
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
	
	
	public void testMinimal_resolveExpirationTime() throws Exception {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date nearestExp = DateUtils.fromSecondsSinceEpoch(nowTS + 10);
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		// Override exp
		anchorClaimsAboutLeaf = new EntityStatementClaimsSet(
			new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
				.expirationTime(nearestExp)
				.build());
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(nearestExp, trustChain.resolveExpirationTime());
	}
	
	
	public void testWithIntermediate_resolveExpirationTime() throws Exception {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date nearestExp = DateUtils.fromSecondsSinceEpoch(nowTS + 10);
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		// Override exp
		intClaimsAboutLeaf = new EntityStatementClaimsSet(
			new JWTClaimsSet.Builder(intClaimsAboutLeaf.toJWTClaimsSet())
				.expirationTime(nearestExp)
				.build());
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(nearestExp, trustChain.resolveExpirationTime());
	}
	
	
	public void testConstructor_nullLeaf() throws JOSEException {
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		try {
			new TrustChain(null, subordinateStatements);
			fail();
		} catch (NullPointerException e) {
			assertNotNull(e.getMessage());
		}
	}
	
	
	public void testConstructor_nullSuperiors() throws JOSEException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		try {
			new TrustChain(leafEC, null);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("There must be at least one subordinate statement", e.getMessage());
		}
	}
	
	
	public void testConstructor_emptySuperiors() throws JOSEException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		try {
			new TrustChain(leafEC, Collections.<EntityStatement>emptyList());
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("There must be at least one subordinate statement", e.getMessage());
		}
	}
	
	
	public void testConstructor_brokenSubIssChain() throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		
		// Replace sub with another
		anchorClaimsAboutLeaf = new EntityStatementClaimsSet(
			new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
				.subject("https://invalid-subject.example.com")
				.build());
		
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		try {
			new TrustChain(leafEC, subordinateStatements);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Broken subject - issuer chain", e.getMessage());
		}
	}
	
	
	public void testConstructor_illegalTrustAnchorConfig() throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		try {
			new TrustChain(leafEC, subordinateStatements, leafEC); // leaf instead of anchor
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Broken subject - issuer chain", e.getMessage());
		}
	}
	
	
	public void testConstructor_illegalTrustAnchorConfig_noSelfStatement() throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		try {
			new TrustChain(leafEC, subordinateStatements, anchorStmtAboutLeaf); // statement instead of anchor
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The trust anchor entity statement must be an entity configuration", e.getMessage());
		}
	}


	public void testConstructor_withIntermediate_violatedMaxPathLength() throws Exception {

		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true), OP_RSA_JWK);

		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		Constraints constraints = new Constraints(0);
		anchorClaimsAboutInt.setConstraints(constraints);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);

		List<EntityStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);

		try {
			new TrustChain(leafEC, subordinateStatements);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Violated max_path_length constraint", e.getMessage());
		}
	}


	public void testConstructor_withIntermediate_violatedEntityTypeConstraint() throws Exception {

		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true), OP_RSA_JWK);

		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		AllowedEntityTypes entityTypeConstraint = new AllowedEntityTypes(Collections.singleton(EntityType.OAUTH_RESOURCE));
		Constraints constraints = new Constraints(-1, null, entityTypeConstraint);
		anchorClaimsAboutInt.setConstraints(constraints);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);

		List<EntityStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);

		try {
			new TrustChain(leafEC, subordinateStatements);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("Violated allowed_entity_types constraint", e.getMessage());
		}
	}
	
	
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
		
		EntityStatement leafEC = EntityStatement.parse(leafJWT);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Invalid subject entity configuration: JWT rejected: Invalid signature", e.getMessage());
		}
	}
	
	
	public void testVerifySignature_invalidAnchorSignature()
		throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		
		RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(ANCHOR_RSA_JWK.getKeyID()).generate();
		
		SignedJWT anchorJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256)
				.type(EntityStatement.JOSE_OBJECT_TYPE)
				.keyID(invalidKey.getKeyID())
				.build(),
			anchorClaimsAboutLeaf.toJWTClaimsSet());
		anchorJWT.sign(new RSASSASigner(invalidKey));
		
		EntityStatement anchorStmtAboutLeaf = EntityStatement.parse(anchorJWT);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Invalid entity statement from https://federation.example.com: JWT rejected: Invalid signature", e.getMessage());
		}
	}
	
	
	public void testVerifySignature_invalidAnchorConfigSignature()
		throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaims = createClaimsSetForAnchor();
		RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(ANCHOR_RSA_JWK.getKeyID()).generate();
		SignedJWT anchorJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256)
				.type(EntityStatement.JOSE_OBJECT_TYPE)
				.keyID(invalidKey.getKeyID())
				.build(),
			anchorClaims.toJWTClaimsSet());
		anchorJWT.sign(new RSASSASigner(invalidKey));
		EntityStatement anchorEC = EntityStatement.parse(anchorJWT);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Invalid trust anchor entity configuration: JWT rejected: Invalid signature", e.getMessage());
		}
	}
	
	
	public void testVerifySignature_anchorKeyNotFoundInItsConfig()
		throws Exception {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		RSAKey newAnchorKey = new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate();
		EntityStatementClaimsSet anchorClaims = createClaimsSetForAnchor();
		anchorClaims = new EntityStatementClaimsSet(
			anchorClaims.getIssuer(),
			anchorClaims.getSubject(),
			anchorClaims.getIssueTime(),
			anchorClaims.getExpirationTime(),
			new JWKSet(newAnchorKey)
		);
		anchorClaims.setFederationEntityMetadata(ANCHOR_METADATA);
		EntityStatement anchorEC = EntityStatement.sign(anchorClaims, newAnchorKey);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Signing JWK with thumbprint " + ANCHOR_RSA_JWK.computeThumbprint() + " not found in trust anchor entity configuration", e.getMessage());
		}
	}
	
	
	// Anchor -> OP
	public void testMinimal_signingJWKNotRegisteredWithAnchor() throws JOSEException, ParseException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		// Replace the signing JWK with some other key
		JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
			.claim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, new JWKSet(new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate()).toJSONObject())
			.build();
		anchorClaimsAboutLeaf = new EntityStatementClaimsSet(jwtClaimsSet);
		
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);
		
		assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
		assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
		
		assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
		
		try {
			trustChain.verifySignatures(ANCHOR_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals(
				"Signing JWK with thumbprint " + OP_RSA_JWK.computeThumbprint() + " not found in subordinate statement issued by https://federation.example.com",
				e.getMessage());
		}
	}
	
	
	public void testResolveMetadataPolicy_simple() throws JOSEException, BadJOSEException, PolicyViolationException {
		
		// Leaf OP self
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		// Anchor about OP
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		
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
		
		anchorClaimsAboutLeaf.setMetadataPolicyJSONObject(metadataPolicyJSONObject);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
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
	
	
	public void testResolveMetadataPolicy_withIntermediate() throws JOSEException, BadJOSEException, PolicyViolationException, ParseException {
		
		// Leaf OP about self
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		// Intermediate about OP
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);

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
		
		intClaimsAboutLeaf.setMetadataPolicyJSONObject(metadataPolicyJSONObject);
		
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		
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
		
		anchorClaimsAboutInt.setMetadataPolicyJSONObject(metadataPolicyJSONObject);
		
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		List<EntityStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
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
	
	
	public void testParseJWTs_null() throws ParseException {
		
		try {
			TrustChain.parse(null);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}
	
	
	public void testParseSerializedJWTs_null() throws ParseException {
		
		try {
			TrustChain.parseSerialized(null);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}
	
	
	public void testParseJWTs_empty() {
		try {
			TrustChain.parse(Collections.<SignedJWT>emptyList());
			fail();
		} catch (ParseException e) {
			assertEquals("There must be at least 2 statement JWTs", e.getMessage());
		}
	}
	
	
	public void testParseJWTs_entityConfigOnly() throws JOSEException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		try {
			TrustChain.parse(Collections.singletonList(leafEC.getSignedJWT()));
			fail();
		} catch (ParseException e) {
			assertEquals("There must be at least 2 statement JWTs", e.getMessage());
		}
	}
	
	
	public void testParseSerializedJWTs_illegalJWTs() {
		
		try {
			TrustChain.parseSerialized(Arrays.asList("abc.def.ghi", "111.222.333"));
			fail();
		} catch (ParseException e) {
			assertEquals("Invalid JWT in trust chain: Invalid JWS header: Invalid JSON object", e.getMessage());
		}
	}
	
	
	public void testParseJWTs_illegalOrderOfStatements_leafNotFirst() throws JOSEException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
		try {
			TrustChain.parseSerialized(Arrays.asList(
				anchorStmtAboutInt.getSignedJWT().serialize(),
				intStmtAboutLeaf.getSignedJWT().serialize(),
				leafEC.getSignedJWT().serialize()));
			fail();
		} catch (ParseException e) {
			assertEquals("Illegal trust chain: The subject entity statement must be an entity configuration", e.getMessage());
		}
	}
	
	
	public void testParseJWTs_illegalOrderOfStatements_superiorChainBroken() throws JOSEException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(INTERMEDIATE_ID), new Subject("https://xxx.exmaple.com"), false);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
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
	
	
	public void testParseJWTs_illegalOrderOfStatements_illegalAnchorConfig() throws JOSEException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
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
	
	
	public void testParseJWTs_ignoreNullsInList() throws JOSEException, ParseException, BadJOSEException {
		
		EntityStatement leafEC = EntityStatement.sign(createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet intClaimsAboutLeaf = createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
		EntityStatement intStmtAboutLeaf = EntityStatement.sign(intClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutInt = createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
		EntityStatement anchorStmtAboutInt = EntityStatement.sign(anchorClaimsAboutInt, ANCHOR_RSA_JWK);
		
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
