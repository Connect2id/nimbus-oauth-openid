/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2021, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.api;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityStatement;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityStatementClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import com.nimbusds.openid.connect.sdk.federation.trust.TrustChain;
import com.nimbusds.openid.connect.sdk.federation.trust.TrustChainTest;
import com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMark;
import com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkEntry;
import com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkID;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;

import static com.nimbusds.openid.connect.sdk.federation.trust.TrustChainTest.*;


public class ResolveStatementClaimsSetTest extends TestCase {
	
	
	private static final Issuer ISS = new Issuer("https://abc-federation.c2id.com");
	private static final Subject SUB = new Subject("https://op.c2id.com");
	private static final Date IAT = DateUtils.fromSecondsSinceEpoch(1000);
	private static final Date EXP = DateUtils.fromSecondsSinceEpoch(2000);
	
	private static final OIDCProviderMetadata OP_METADATA = new OIDCProviderMetadata(
		new Issuer(SUB),
		Collections.singletonList(SubjectType.PAIRWISE),
		Collections.singletonList(ClientRegistrationType.AUTOMATIC),
		null,
		URI.create("https://op.c2id.com/jwks.jwt"),
		null);
	
	private static final Map<EntityType, JSONObject> METADATA = new HashMap<>();
	
	static {
		METADATA.put(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
	}
	
	
	public void testClaimNames() {
		
		assertEquals("iss", ResolveStatementClaimsSet.ISS_CLAIM_NAME);
		assertEquals("sub", ResolveStatementClaimsSet.SUB_CLAIM_NAME);
		assertEquals("iat", ResolveStatementClaimsSet.IAT_CLAIM_NAME);
		assertEquals("exp", ResolveStatementClaimsSet.EXP_CLAIM_NAME);
		assertEquals("metadata", ResolveStatementClaimsSet.METADATA_CLAIM_NAME);
		assertEquals("trust_marks", ResolveStatementClaimsSet.TRUST_MARKS_CLAIM_NAME);
		assertEquals("trust_chain", ResolveStatementClaimsSet.TRUST_CHAIN_CLAIM_NAME);
		
		assertTrue(ResolveStatementClaimsSet.getStandardClaimNames().contains(ResolveStatementClaimsSet.ISS_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getStandardClaimNames().contains(ResolveStatementClaimsSet.SUB_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getStandardClaimNames().contains(ResolveStatementClaimsSet.IAT_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getStandardClaimNames().contains(ResolveStatementClaimsSet.EXP_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getStandardClaimNames().contains(ResolveStatementClaimsSet.METADATA_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getStandardClaimNames().contains(ResolveStatementClaimsSet.TRUST_MARKS_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getStandardClaimNames().contains(ResolveStatementClaimsSet.TRUST_CHAIN_CLAIM_NAME));
		assertEquals(7, ResolveStatementClaimsSet.getStandardClaimNames().size());
		
		try {
			ResolveStatementClaimsSet.getStandardClaimNames().add("test");
			fail();
		} catch (UnsupportedOperationException e) {
			assertNull(e.getMessage());
		}

		assertTrue(ResolveStatementClaimsSet.getRequiredClaimNames().contains(ResolveStatementClaimsSet.ISS_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getRequiredClaimNames().contains(ResolveStatementClaimsSet.SUB_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getRequiredClaimNames().contains(ResolveStatementClaimsSet.IAT_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getRequiredClaimNames().contains(ResolveStatementClaimsSet.EXP_CLAIM_NAME));
		assertTrue(ResolveStatementClaimsSet.getRequiredClaimNames().contains(ResolveStatementClaimsSet.METADATA_CLAIM_NAME));
		assertEquals(5, ResolveStatementClaimsSet.getRequiredClaimNames().size());

		try {
			ResolveStatementClaimsSet.getRequiredClaimNames().add("test");
			fail();
		} catch (UnsupportedOperationException e) {
			assertNull(e.getMessage());
		}
	}
	
	
	public void testMinimal() throws ParseException {
		
		ResolveStatementClaimsSet claimsSet = new ResolveStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA);
		
		claimsSet.validate();
		
		assertEquals(ISS, claimsSet.getIssuer());
		assertEquals(SUB, claimsSet.getSubject());
		assertEquals(IAT, claimsSet.getIssueTime());
		assertEquals(EXP, claimsSet.getExpirationTime());
		assertEquals(OP_METADATA.toJSONObject(), claimsSet.getOPMetadata().toJSONObject());
		assertNull(claimsSet.getTrustMarks());
		assertNull(claimsSet.getTrustChain());
		
		assertEquals(5, claimsSet.toJSONObject().size());
		
		claimsSet = new ResolveStatementClaimsSet(claimsSet.toJWTClaimsSet());
		
		assertEquals(ISS, claimsSet.getIssuer());
		assertEquals(SUB, claimsSet.getSubject());
		assertEquals(IAT, claimsSet.getIssueTime());
		assertEquals(EXP, claimsSet.getExpirationTime());
		assertEquals(OP_METADATA.toJSONObject(), claimsSet.getOPMetadata().toJSONObject());
		assertNull(claimsSet.getTrustMarks());
		assertNull(claimsSet.getTrustChain());
	}
	
	
	public void testWithTrustChain() throws JOSEException, ParseException {
		
		ResolveStatementClaimsSet claimsSet = new ResolveStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA);
		
		// trust_chain
		
		EntityStatement leafEC = EntityStatement.sign(TrustChainTest.createClaimsSetForOP(), OP_RSA_JWK);
		
		EntityStatementClaimsSet anchorClaimsAboutLeaf = createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
		EntityStatement anchorStmtAboutLeaf = EntityStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);
		
		List<EntityStatement> superiorStatements = Collections.singletonList(anchorStmtAboutLeaf);
		TrustChain trustChain = new TrustChain(leafEC, superiorStatements);
		
		claimsSet.setTrustChain(trustChain);
		
		JSONObject jsonObject = claimsSet.toJSONObject();
		
		assertEquals(trustChain.toSerializedJWTs(), jsonObject.get("trust_chain"));
		
		claimsSet = new ResolveStatementClaimsSet(claimsSet.toJWTClaimsSet());
		
		assertEquals(ISS, claimsSet.getIssuer());
		assertEquals(SUB, claimsSet.getSubject());
		assertEquals(IAT, claimsSet.getIssueTime());
		assertEquals(EXP, claimsSet.getExpirationTime());
		assertEquals(OP_METADATA.toJSONObject(), claimsSet.getOPMetadata().toJSONObject());
		assertNull(claimsSet.getTrustMarks());
		assertEquals(trustChain.toSerializedJWTs(), claimsSet.getTrustChain().toSerializedJWTs());
		
		// clear trust_chain
		claimsSet.setTrustChain(null);
		assertNull(claimsSet.getTrustChain());
	}
	
	
	public void testWithTrustMarks() throws JOSEException {
		
		ResolveStatementClaimsSet claimsSet = new ResolveStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA);
		
		// trust_marks
		
		TrustMarkClaimsSet trustMarkClaimsSet_1 = new TrustMarkClaimsSet(
			new Issuer("https://tm1.example.com"),
			SUB,
			new TrustMarkID("tm-1"),
			IAT);
		TrustMarkClaimsSet trustMarkClaimsSet_2 = new TrustMarkClaimsSet(
			new Issuer("https://tm2.example.com"),
			SUB,
			new TrustMarkID("tm-2"),
			IAT);
		
		TrustMark tm_1 = TrustMark.sign(trustMarkClaimsSet_1, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());
		TrustMark tm_2 = TrustMark.sign(trustMarkClaimsSet_2, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());
		
		List<TrustMarkEntry> marks = new LinkedList<>();
		marks.add(new TrustMarkEntry(tm_1));
		marks.add(new TrustMarkEntry(tm_2));
		
		claimsSet.setTrustMarks(marks);
		
		assertEquals(marks.get(0).getID(), claimsSet.getTrustMarks().get(0).getID());
		assertEquals(marks.get(0).getTrustMark().getSignedJWT().serialize(), claimsSet.getTrustMarks().get(0).getTrustMark().getSignedJWT().serialize());
		assertEquals(marks.get(1).getID(), claimsSet.getTrustMarks().get(1).getID());
		assertEquals(marks.get(1).getTrustMark().getSignedJWT().serialize(), claimsSet.getTrustMarks().get(1).getTrustMark().getSignedJWT().serialize());
		assertEquals(2, claimsSet.getTrustMarks().size());
		
		// clear trust_marks
		claimsSet.setTrustMarks(null);
		assertNull(claimsSet.getTrustMarks());
	}
	
	
	public void testInvalidJWTClaimsSet() {
		
		try {
			new ResolveStatementClaimsSet(new JWTClaimsSet.Builder().build());
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid iss", e.getMessage());
		}
	}
	
	
	public void testConstructor_rejectNullIssuer_asEntityID() {
		
		try {
			new ResolveStatementClaimsSet(
				null,
				new EntityID("https://op.example.com"),
				new Date(),
				new Date(),
				METADATA
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}
	
	
	public void testConstructor_rejectNullSubject_asEntityID() {
		
		try {
			new ResolveStatementClaimsSet(
				new EntityID("https://fed.example.com"),
				null,
				new Date(),
				new Date(),
				METADATA
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}
	
	
	public void testConstructor_rejectNullIssueTime() {
		
		try {
			new ResolveStatementClaimsSet(
				new EntityID("https://fed.example.com"),
				new EntityID("https://op.example.com"),
				null,
				new Date(),
				METADATA
			);
			fail();
		} catch (NullPointerException e) {
			assertEquals("The iat must not be null", e.getMessage());
		}
	}
	
	
	public void testConstructor_rejectNullExpirationTime() {
		
		try {
			new ResolveStatementClaimsSet(
				new EntityID("https://fed.example.com"),
				new EntityID("https://op.example.com"),
				new Date(),
				null,
				METADATA
			);
			fail();
		} catch (NullPointerException e) {
			assertEquals("The exp must not be null", e.getMessage());
		}
	}
	
	
	public void testConstructor_rejectNullMetadata() {
		
		try {
			new ResolveStatementClaimsSet(
				new EntityID("https://fed.example.com"),
				new EntityID("https://op.example.com"),
				new Date(),
				new Date(),
				null
			);
			fail();
		} catch (NullPointerException e) {
			assertNotNull(e.getMessage());
		}
	}
	
	
	public void testConstructor_rejectNullIssuer() {
		
		try {
			new ResolveStatementClaimsSet(
				null,
				new Subject("https://op.example.com"),
				new Date(),
				new Date(),
				METADATA
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}
	
	
	public void testConstructor_rejectNullSubject() {
		
		try {
			new ResolveStatementClaimsSet(
				new Issuer("https://fed.example.com"),
				null,
				new Date(),
				new Date(),
				METADATA
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}


	public void testJWTVerifier() {

		ResolveStatementClaimsSet.Verifier verifier = new ResolveStatementClaimsSet.Verifier();
		assertEquals(ResolveStatementClaimsSet.getRequiredClaimNames(), verifier.getRequiredClaims());
		assertTrue(verifier.getExactMatchClaims().toJSONObject().isEmpty());
		assertTrue(verifier.getProhibitedClaims().isEmpty());
		assertNull(verifier.getAcceptedAudienceValues());
	}


	public void testValidate() throws ParseException {

		ResolveStatementClaimsSet claimsSet = new ResolveStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA);

		// pass
		claimsSet.validate();

		// remove iss
		try {
			new ResolveStatementClaimsSet(
				new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
					.issuer(null)
					.build()
			);
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid iss", e.getMessage());
		}

		// remove sub
		try {
			new ResolveStatementClaimsSet(
				new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
					.subject(null)
					.build()
			);
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid sub", e.getMessage());
		}

		// remove iat
		try {
			new ResolveStatementClaimsSet(
				new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
					.issueTime(null)
					.build()
			);
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid iat", e.getMessage());
		}

		// remove exp
		try {
			new ResolveStatementClaimsSet(
				new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
					.expirationTime(null)
					.build()
			);
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid exp", e.getMessage());
		}

		// remove metadata
		try {
			new ResolveStatementClaimsSet(
				new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
					.claim(ResolveStatementClaimsSet.METADATA_CLAIM_NAME, null)
					.build()
			);
			fail();
		} catch (ParseException e) {
			assertEquals("Resolve statement requires metadata", e.getMessage());
		}
	}
}
