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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.as.AuthorizationServerMetadata;
import com.nimbusds.oauth2.sdk.client.ClientMetadata;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityStatementClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.FederationEntityMetadata;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataParameterPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.AdditionalOperators;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.LTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.EssentialOperator;
import com.nimbusds.openid.federation.sdk.registration.ExplicitClientRegistrationClaimsSet;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.trust.marks.*;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;


public class EntityStatementClaimsSetTest extends TestCase {
	

	private static final EntityID TA = new EntityID("https://ta.c2id.com");

	private static final EntityID INT = new EntityID("https://int.c2id.com");

	private static final EntityID OP = new EntityID("https://op.c2id.com");

	private static final EntityID RP = new EntityID("https://rp.c2id.com");

	private static final Date NOW = DateUtils.nowWithSecondsPrecision();

	private static final Date IAT = NOW;

	private static final Date EXP = new Date(NOW.getTime() + 3_600_1000);

	private static final RSAKey RSA_JWK;

	private static final JWKSet JWK_SET;
	
	
	static {
		try {
			RSA_JWK = new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate();
			JWK_SET = new JWKSet(RSA_JWK.toPublicJWK());
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}
	}
	
	
	public void testConstants() {
		
		assertEquals("iss", EntityStatementClaimsSet.ISS_CLAIM_NAME);
		assertEquals("sub", EntityStatementClaimsSet.SUB_CLAIM_NAME);
		assertEquals("iat", EntityStatementClaimsSet.IAT_CLAIM_NAME);
		assertEquals("exp", EntityStatementClaimsSet.EXP_CLAIM_NAME);
		assertEquals("jwks", EntityStatementClaimsSet.JWKS_CLAIM_NAME);
		assertEquals("authority_hints", EntityStatementClaimsSet.AUTHORITY_HINTS_CLAIM_NAME);
		assertEquals("metadata", EntityStatementClaimsSet.METADATA_CLAIM_NAME);
		assertEquals("metadata_policy", EntityStatementClaimsSet.METADATA_POLICY_CLAIM_NAME);
		assertEquals("constraints", EntityStatementClaimsSet.CONSTRAINTS_CLAIM_NAME);
		assertEquals("crit", EntityStatementClaimsSet.CRIT_CLAIM_NAME);
		assertEquals("metadata_policy_crit", EntityStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME);
		assertEquals("trust_marks", EntityStatementClaimsSet.TRUST_MARKS_CLAIM_NAME);
		assertEquals("trust_mark_issuers", EntityStatementClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME);
		assertEquals("trust_mark_owners", EntityStatementClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME);
		assertEquals("source_endpoint", EntityStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME);
	}


	public void testStandardClaimNames() {

		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.ISS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.SUB_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.IAT_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.EXP_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.JWKS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.AUTHORITY_HINTS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.METADATA_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.METADATA_POLICY_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.CONSTRAINTS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.CRIT_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.TRUST_MARKS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getStandardClaimNames().contains(EntityStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME));
		assertEquals(15, EntityStatementClaimsSet.getStandardClaimNames().size());

		try {
			EntityStatementClaimsSet.getStandardClaimNames().add("test");
			fail();
		} catch (UnsupportedOperationException e) {
			assertNull(e.getMessage());
		}
	}


	public void testRequiredClaimNames() {

		assertTrue(EntityStatementClaimsSet.getRequiredClaimNames().contains(EntityStatementClaimsSet.ISS_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getRequiredClaimNames().contains(EntityStatementClaimsSet.SUB_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getRequiredClaimNames().contains(EntityStatementClaimsSet.IAT_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getRequiredClaimNames().contains(EntityStatementClaimsSet.EXP_CLAIM_NAME));
		assertTrue(EntityStatementClaimsSet.getRequiredClaimNames().contains(EntityStatementClaimsSet.JWKS_CLAIM_NAME));
		assertEquals(5, EntityStatementClaimsSet.getRequiredClaimNames().size());

		try {
			EntityStatementClaimsSet.getRequiredClaimNames().add("test");
			fail();
		} catch (UnsupportedOperationException e) {
			assertNull(e.getMessage());
		}
	}
	
	
	public void testSS_minimal()
		throws Exception {
		
		Issuer iss = TA.toIssuer();
		Subject sub = OP.toSubject();
		
		// Test ID and EntityID constructors
		for (EntityStatementClaimsSet stmt: Arrays.asList(
			new EntityStatementClaimsSet(iss, sub, IAT, EXP, JWK_SET),
			new EntityStatementClaimsSet(TA, OP, IAT, EXP, JWK_SET)
		)) {
			
			assertFalse(stmt.isEntityConfiguration());
			assertTrue(stmt.isSubordinateStatement());
			assertFalse(stmt.hasMetadata());
			
			assertEquals(iss, stmt.getIssuer());
			assertEquals(iss.getValue(), stmt.getIssuerEntityID().getValue());
			assertEquals(sub, stmt.getSubject());
			assertEquals(sub.getValue(), stmt.getSubjectEntityID().getValue());
			assertEquals(IAT, stmt.getIssueTime());
			assertEquals(EXP, stmt.getExpirationTime());
			assertEquals(JWK_SET.toJSONObject(), stmt.getJWKSet().toJSONObject());
			
			assertNull(stmt.getAudience());
			assertNull(stmt.getAuthorityHints());
			assertNull(stmt.getRPMetadata());
			assertNull(stmt.getOPMetadata());
			assertNull(stmt.getOAuthClientMetadata());
			assertNull(stmt.getASMetadata());
			assertNull(stmt.getFederationEntityMetadata());
			assertNull(stmt.getMetadataPolicyJSONObject());
			assertNull(stmt.getConstraints());
			assertNull(stmt.getTrustMarks());
			assertNull(stmt.getTrustMarkIssuers());
			assertNull(stmt.getTrustMarkOwners());
			assertNull(stmt.getCriticalExtensionClaims());
			assertNull(stmt.getCriticalMetadataPolicyExtensions());
			assertNull(stmt.getSourceEndpointURI());
			
			JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();
			
			assertEquals(iss.getValue(), jwtClaimsSet.getIssuer());
			assertEquals(sub.getValue(), jwtClaimsSet.getSubject());
			assertEquals(IAT, jwtClaimsSet.getIssueTime());
			assertEquals(EXP, jwtClaimsSet.getExpirationTime());
			assertEquals(JWK_SET.toJSONObject(), jwtClaimsSet.getJSONObjectClaim("jwks"));
			assertEquals(5, jwtClaimsSet.getClaims().size());
			
			stmt = new EntityStatementClaimsSet(jwtClaimsSet);

			assertFalse(stmt.isEntityConfiguration());
			assertTrue(stmt.isSubordinateStatement());
			assertFalse(stmt.hasMetadata());
			
			assertEquals(iss, stmt.getIssuer());
			assertEquals(iss.getValue(), stmt.getIssuerEntityID().getValue());
			assertEquals(sub, stmt.getSubject());
			assertEquals(sub.getValue(), stmt.getSubjectEntityID().getValue());
			assertEquals(IAT, stmt.getIssueTime());
			assertEquals(EXP, stmt.getExpirationTime());
			assertEquals(JWK_SET.toJSONObject(), stmt.getJWKSet().toJSONObject());

			assertNull(stmt.getAudience());
			assertNull(stmt.getAuthorityHints());
			assertNull(stmt.getRPMetadata());
			assertNull(stmt.getOPMetadata());
			assertNull(stmt.getOAuthClientMetadata());
			assertNull(stmt.getASMetadata());
			assertNull(stmt.getFederationEntityMetadata());
			assertNull(stmt.getMetadataPolicyJSONObject());
			assertNull(stmt.getConstraints());
			assertNull(stmt.getTrustMarks());
			assertNull(stmt.getTrustMarkIssuers());
			assertNull(stmt.getTrustMarkOwners());
			assertNull(stmt.getCriticalExtensionClaims());
			assertNull(stmt.getCriticalMetadataPolicyExtensions());
			assertNull(stmt.getSourceEndpointURI());
		}
	}
	
	
	public void testSS_minimal_noJWKSet() {

		Issuer iss = TA.toIssuer();
		Subject sub = RP.toSubject();
		
		// Test ID and EntityID constructors
		for (EntityStatementClaimsSet stmt: Arrays.asList(
			new EntityStatementClaimsSet(iss, sub, IAT, EXP, null),
			new EntityStatementClaimsSet(new EntityID(iss.getValue()), new EntityID(sub.getValue()), IAT, EXP, null)
		)) {

			assertFalse(stmt.isEntityConfiguration());
			assertTrue(stmt.isSubordinateStatement());
			assertFalse(stmt.hasMetadata());
			
			assertEquals(iss, stmt.getIssuer());
			assertEquals(iss.getValue(), stmt.getIssuerEntityID().getValue());
			assertEquals(sub, stmt.getSubject());
			assertEquals(sub.getValue(), stmt.getSubjectEntityID().getValue());
			assertEquals(IAT, stmt.getIssueTime());
			assertEquals(EXP, stmt.getExpirationTime());
			assertNull(stmt.getJWKSet());
			
			try {
				stmt.toJWTClaimsSet();
				fail();
			} catch (ParseException e) {
				assertEquals("Missing or invalid jwks", e.getMessage());
			}
		}
	}


	public void testConstructor_preventLeakOfPrivateKeyMaterial() {

		Issuer iss = TA.toIssuer();
		Subject sub = OP.toSubject();

		JWKSet jwkSet = new JWKSet(RSA_JWK);
		assertTrue(jwkSet.containsNonPublicKeys());

		// Test ID and EntityID constructors
		for (EntityStatementClaimsSet stmt: Arrays.asList(
			new EntityStatementClaimsSet(
				iss,
				sub,
				IAT,
				EXP,
				jwkSet),
			new EntityStatementClaimsSet(
				new EntityID(iss.getValue()),
				new EntityID(sub.getValue()),
				IAT,
				EXP,
				jwkSet))) {


			assertFalse(stmt.getJWKSet().containsNonPublicKeys());
			assertNotSame(jwkSet, stmt.getJWKSet());
			assertEquals(jwkSet.toPublicJWKSet(), stmt.getJWKSet());
		}
	}


	private static FederationEntityMetadata createFederationEntityMetadata() {

		FederationEntityMetadata metadata = new FederationEntityMetadata();
		metadata.setFederationFetchEndpointURI(URI.create("https://federation.c2id.com/api"));
		return metadata;
	}
	
	
	private static OIDCClientMetadata createRPMetadata() {
		
		OIDCClientMetadata rpMetadata = new OIDCClientMetadata();
		rpMetadata.setRedirectionURI(URI.create("https://example.com"));
		rpMetadata.applyDefaults();
		return rpMetadata;
	}
	
	
	private static OIDCProviderMetadata createOPMetadata() {
		
		OIDCProviderMetadata opMetadata = new OIDCProviderMetadata(
			OP.toIssuer(),
			Arrays.asList(SubjectType.PUBLIC, SubjectType.PAIRWISE),
			URI.create("https://openid.c2id.com/jwks.json")
		);
		opMetadata.applyDefaults();
		return opMetadata;
	}
	
	
	private static ClientMetadata createOAuthClientMetadata() {
		
		ClientMetadata clientMetadata = new ClientMetadata();
		clientMetadata.setRedirectionURI(URI.create("https://example.com"));
		clientMetadata.applyDefaults();
		return clientMetadata;
	}
	
	
	private static AuthorizationServerMetadata createASMetadata() {
		
		AuthorizationServerMetadata asMetadata = new AuthorizationServerMetadata(OP.toIssuer());
		asMetadata.applyDefaults();
		return asMetadata;
	}
	
	
	private static JSONObject createOPMetadataPolicy() throws ParseException {
		
		return JSONObjectUtils.parse("{\"response_types\":{\"subset_of\": [\"code\"]}}");
	}
	
	
	public void testEC_withRPMetadata()
		throws Exception {
		
		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(RP, IAT, EXP, JWK_SET);
		
		try {
			new EntityStatementClaimsSet(stmt.toJWTClaimsSet());
			fail();
		} catch (ParseException e) {
			assertEquals("Entity configuration requires metadata", e.getMessage());
		}
		assertTrue(stmt.isEntityConfiguration());
		assertFalse(stmt.hasMetadata());
		
		// authority_hints
		List<EntityID> authorityHints = Collections.singletonList(TA);
		stmt.setAuthorityHints(authorityHints);
		assertEquals(authorityHints, stmt.getAuthorityHints());
		
		// metadata -> openid_relying_party
		OIDCClientMetadata rpMetadata = createRPMetadata();
		stmt.setRPMetadata(rpMetadata);
		assertEquals(rpMetadata.toJSONObject(), stmt.getRPMetadata().toJSONObject());
		
		// passes now
		assertTrue(stmt.hasMetadata());
		new EntityStatementClaimsSet(stmt.toJWTClaimsSet());
		
		// crit
		Set<String> crit = Collections.singleton("jti");
		stmt.setCriticalExtensionClaims(crit);
		assertEquals(crit, stmt.getCriticalExtensionClaims());
		
		try {
			new EntityStatementClaimsSet(stmt.toJWTClaimsSet());
			fail();
		} catch (ParseException e) {
			assertEquals("Missing jti", e.getMessage());
		}
		
		// jti
		stmt.setClaim("jti", "be0Chi8U");

		new EntityStatementClaimsSet(stmt.toJWTClaimsSet());
		
		// output
		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();
		
		assertEquals(RP.getValue(), jwtClaimsSet.getIssuer());
		assertEquals(RP.getValue(), jwtClaimsSet.getSubject());
		assertEquals(IAT, jwtClaimsSet.getIssueTime());
		assertEquals(EXP, jwtClaimsSet.getExpirationTime());
		assertEquals(JWK_SET.toJSONObject(), jwtClaimsSet.getJSONObjectClaim("jwks"));
		assertEquals(authorityHints.get(0).getValue(), jwtClaimsSet.getStringListClaim("authority_hints").get(0));
		
		Map<String,Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
		OIDCClientMetadata parsedRPMetadata = OIDCClientMetadata.parse(new JSONObject(com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, "openid_relying_party")));
		assertEquals(rpMetadata.toJSONObject(), parsedRPMetadata.toJSONObject());
		assertEquals(1, metadata.size());
		
		assertEquals(crit, new HashSet<>(jwtClaimsSet.getStringListClaim("crit")));
		assertEquals("be0Chi8U", jwtClaimsSet.getJWTID());

		// parse
		EntityStatementClaimsSet parsed = new EntityStatementClaimsSet(jwtClaimsSet);
		
		assertEquals(stmt.getIssuer(), parsed.getIssuer());
		assertEquals(stmt.getSubject(), parsed.getSubject());
		assertEquals(stmt.getIssueTime(), parsed.getIssueTime());
		assertEquals(stmt.getExpirationTime(), parsed.getExpirationTime());
		assertEquals(stmt.getJWKSet().toJSONObject(), parsed.getJWKSet().toJSONObject());
		assertEquals(stmt.getAuthorityHints(), parsed.getAuthorityHints());
		assertEquals(stmt.getRPMetadata().toJSONObject(), parsed.getRPMetadata().toJSONObject());
		assertEquals(stmt.getMetadataPolicyJSONObject(), parsed.getMetadataPolicyJSONObject());
		assertEquals(stmt.getCriticalExtensionClaims(), parsed.getCriticalExtensionClaims());
		assertEquals(stmt.getStringClaim("jti"), parsed.getStringClaim("jti"));
	}

	
	public void testEC_withOPMetadata()
		throws Exception {
		
		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(OP, IAT, EXP, JWK_SET);
		
		OIDCProviderMetadata opMetadata = createOPMetadata();
		
		stmt.setOPMetadata(opMetadata);
		assertEquals(opMetadata.toJSONObject(), stmt.getOPMetadata().toJSONObject());
		
		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();
		Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
		assertEquals(opMetadata.toJSONObject(), new JSONObject(com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, "openid_provider")));
		
		stmt = new EntityStatementClaimsSet(jwtClaimsSet);
		assertEquals(opMetadata.toJSONObject(), stmt.getOPMetadata().toJSONObject());
		
		stmt.setOPMetadata(null);
		assertNull(stmt.getOPMetadata());
	}
	
	
	public void testEC_withASMetadata()
		throws Exception {

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(OP, IAT, EXP, JWK_SET);
		
		AuthorizationServerMetadata asMetadata = createASMetadata();
		
		stmt.setASMetadata(asMetadata);
		assertEquals(asMetadata.toJSONObject(), stmt.getASMetadata().toJSONObject());
		
		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();
		Map<String,Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
		assertEquals(asMetadata.toJSONObject(), new JSONObject(com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, "oauth_authorization_server")));
		
		stmt = new EntityStatementClaimsSet(jwtClaimsSet);
		assertEquals(asMetadata.toJSONObject(), stmt.getASMetadata().toJSONObject());
		
		stmt.setASMetadata(null);
		assertNull(stmt.getASMetadata());
	}
	
	
	public void testEC_withOAuthClientMetadata()
		throws Exception {
		
		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(RP, IAT, EXP, JWK_SET);
		
		ClientMetadata clientMetadata = createOAuthClientMetadata();
		
		stmt.setOAuthClientMetadata(clientMetadata);
		assertEquals(clientMetadata.toJSONObject(), stmt.getOAuthClientMetadata().toJSONObject());
		
		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();
		Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
		assertEquals(clientMetadata.toJSONObject(), com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, "oauth_client"));
		
		stmt = new EntityStatementClaimsSet(jwtClaimsSet);
		assertEquals(clientMetadata.toJSONObject(), stmt.getOAuthClientMetadata().toJSONObject());
		
		stmt.setOAuthClientMetadata(null);
		assertNull(stmt.getOAuthClientMetadata());
	}
	
	
	public void testEC_withFederationEntityMetadata()
		throws Exception {
		
		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA, IAT, EXP, JWK_SET);
		assertTrue(stmt.isEntityConfiguration());
		assertFalse(stmt.isSubordinateStatement());
		
		FederationEntityMetadata fedMetadata = createFederationEntityMetadata();
		
		stmt.setFederationEntityMetadata(fedMetadata);
		assertEquals(fedMetadata.toJSONObject(), stmt.getFederationEntityMetadata().toJSONObject());
		
		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();
		Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
		assertEquals(fedMetadata.toJSONObject(), com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, "federation_entity"));
		
		stmt = new EntityStatementClaimsSet(jwtClaimsSet);
		assertEquals(fedMetadata.toJSONObject(), stmt.getFederationEntityMetadata().toJSONObject());
		
		stmt.setFederationEntityMetadata(null);
		assertNull(stmt.getFederationEntityMetadata());
	}
	
	
	public void testTypedMetadataPolicy()
		throws PolicyViolationException, ParseException {
		
		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA.toIssuer(), INT.toSubject(), IAT, EXP, JWK_SET);
		assertTrue(stmt.isSubordinateStatement());
		
		// get null
		assertNull(stmt.getMetadataPolicy(EntityType.OPENID_PROVIDER));
		assertNull(stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY));
		
		String opPolicyJSON =
			"{" +
			"    \"contacts\": {" +
			"      \"add\": [\"ops@edugain.geant.org\"]" +
			"    }" +
			"}";
		JSONObject opJSONObject = JSONObjectUtils.parse(opPolicyJSON);
		
		String rpPolicyJSON =
			"{" +
			"    \"contacts\": {" +
			"      \"add\": [\"ops@edugain.geant.org\"]" +
			"   }" +
			"}";
		JSONObject rpJSONObject = JSONObjectUtils.parse(rpPolicyJSON);
		
		MetadataPolicy opPolicy = MetadataPolicy.parse(rpJSONObject, null);
		MetadataPolicy rpPolicy = MetadataPolicy.parse(rpJSONObject, null);
		
		// set
		stmt.setMetadataPolicy(EntityType.OPENID_PROVIDER, opPolicy);
		stmt.setMetadataPolicy(EntityType.OPENID_RELYING_PARTY, rpPolicy);
		
		JSONObject policyJSONObject = stmt.getMetadataPolicyJSONObject();
		
		JSONObject expectedPolicyJSONObject = new JSONObject();
		expectedPolicyJSONObject.put(EntityType.OPENID_PROVIDER.getValue(), opJSONObject);
		expectedPolicyJSONObject.put(EntityType.OPENID_RELYING_PARTY.getValue(), rpJSONObject);
		assertEquals(expectedPolicyJSONObject, policyJSONObject);
		
		// get
		assertEquals(opJSONObject, stmt.getMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());
		assertEquals(rpJSONObject, stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY).toJSONObject());
		
		// delete
		stmt.setMetadataPolicy(EntityType.OPENID_PROVIDER, null);
		stmt.setMetadataPolicy(EntityType.OPENID_RELYING_PARTY, null);
		
		// get null
		assertNull(stmt.getMetadataPolicy(EntityType.OPENID_PROVIDER));
		assertNull(stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY));
		
		assertNull(stmt.getMetadataPolicyJSONObject());
	}


	public void testMetadataPolicy_customOperatorSchema()
		throws PolicyViolationException {

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA.toIssuer(), INT.toSubject(), IAT, EXP, JWK_SET);
		assertTrue(stmt.isSubordinateStatement());

		String paramName = "default_max_age";
		EssentialOperator maxAgeEssential = EssentialOperator.create(true);
		LTEOperator maxAgeLTE = LTEOperator.create(3600L); // custom operator

		MetadataParameterPolicy defaultMaxAgePolicy = new MetadataParameterPolicy(
			paramName,
			Arrays.asList(
				(Operator) maxAgeEssential,
				maxAgeLTE
			),
			AdditionalOperators.INSTANCE
		);

		MetadataPolicy rpPolicy = new MetadataPolicy(Collections.singleton(defaultMaxAgePolicy));

		assertEquals("{\"default_max_age\":{\"lte\":3600,\"essential\":true}}", rpPolicy.toJSONString());

		stmt.setMetadataPolicy(EntityType.OPENID_RELYING_PARTY, rpPolicy);

		// The std schema doesn't support the "lte" operator, so it's being ignored
		rpPolicy = stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY);
		assertEquals("{\"default_max_age\":{\"essential\":true}}", rpPolicy.toJSONString());

		rpPolicy = stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY, AdditionalOperators.INSTANCE);
		assertEquals("{\"default_max_age\":{\"lte\":3600,\"essential\":true}}", rpPolicy.toJSONString());

		// Marking "lte" as critical
		stmt.setCriticalMetadataPolicyExtensions(Collections.singleton(LTEOperator.NAME));
		assertEquals(Collections.singleton(LTEOperator.NAME), stmt.getCriticalMetadataPolicyExtensions());

		rpPolicy = stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY, AdditionalOperators.INSTANCE);
		assertEquals("{\"default_max_age\":{\"lte\":3600,\"essential\":true}}", rpPolicy.toJSONString());

		try {
			stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY);
			fail();
		} catch (PolicyViolationException e) {
			assertEquals("Unsupported critical policy operator: lte", e.getMessage());
		}
	}


	public void testMetadataPolicy_parseException_illegalTypedMetadata()
		throws Exception {

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA.toIssuer(), INT.toSubject(), IAT, EXP, JWK_SET);
		assertTrue(stmt.isSubordinateStatement());

		JSONObject metadataPolicyJSONObject = new JSONObject();

		JSONObject opMetadataPolicyJSONObject = createOPMetadataPolicy();
		metadataPolicyJSONObject.put(EntityType.OPENID_PROVIDER.getValue(), opMetadataPolicyJSONObject);

		metadataPolicyJSONObject.put(EntityType.OPENID_RELYING_PARTY.getValue(), "aaa"); // illegal

		stmt.setClaim(EntityStatementClaimsSet.METADATA_POLICY_CLAIM_NAME, metadataPolicyJSONObject);

		MetadataPolicy opMetadataPolicy = stmt.getMetadataPolicy(EntityType.OPENID_PROVIDER);
		assertEquals(opMetadataPolicyJSONObject, opMetadataPolicy.toJSONObject());

		assertNull(stmt.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY));

		assertEquals(metadataPolicyJSONObject, stmt.getMetadataPolicyJSONObject());
	}


	public void testConstraints()
		throws Exception {

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA.toIssuer(), INT.toSubject(), IAT, EXP, JWK_SET);
		assertTrue(stmt.isSubordinateStatement());

		assertNull(stmt.getConstraints());

		int maxPathLength = 3;
		Constraints constraints = new Constraints(maxPathLength);

		stmt.setConstraints(constraints);

		assertEquals(constraints, stmt.getConstraints());

		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();

		Map<String, Object> constraintsJSONObject = jwtClaimsSet.getJSONObjectClaim(EntityStatementClaimsSet.CONSTRAINTS_CLAIM_NAME);
		assertEquals(3L, constraintsJSONObject.get("max_path_length"));
		assertEquals(1, constraintsJSONObject.size());

		// Serialise and parse
		assertEquals(jwtClaimsSet, new EntityStatementClaimsSet(jwtClaimsSet).toJWTClaimsSet());

		// remove
		stmt.setConstraints(null);

		assertNull(stmt.getConstraints());
	}


	public void testConstraints_parseException() {

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA.toIssuer(), INT.toSubject(), IAT, EXP, JWK_SET);
		assertTrue(stmt.isSubordinateStatement());

		stmt.setClaim(EntityStatementClaimsSet.CONSTRAINTS_CLAIM_NAME, "aaa"); // illegal

		assertNull(stmt.getConstraints());
	}


	public void testConstraints_parseException_withinObject() {

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA.toIssuer(), INT.toSubject(), IAT, EXP, JWK_SET);
		assertTrue(stmt.isSubordinateStatement());

		JSONObject constraintsJSONObject = new JSONObject();
		constraintsJSONObject.put("max_path_length", "xxx"); // illegal
		stmt.setClaim(EntityStatementClaimsSet.CONSTRAINTS_CLAIM_NAME, constraintsJSONObject);

		assertNull(stmt.getConstraints());
	}


	public void testCriticalMetadataPolicyExtensions() throws ParseException {

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA.toIssuer(), INT.toSubject(), IAT, EXP, JWK_SET);
		assertTrue(stmt.isSubordinateStatement());

		assertNull(stmt.getCriticalMetadataPolicyExtensions());

		Set<OperatorName> crit = new HashSet<>(Arrays.asList(new OperatorName("lte"), new OperatorName("gte")));

		stmt.setCriticalMetadataPolicyExtensions(crit);

		assertEquals(crit, stmt.getCriticalMetadataPolicyExtensions());

		// serialise and parse
		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();

		assertEquals(jwtClaimsSet, new EntityStatementClaimsSet(jwtClaimsSet).toJWTClaimsSet());

		// remove
		stmt.setCriticalMetadataPolicyExtensions(null);
		assertNull(stmt.getCriticalMetadataPolicyExtensions());
	}
	
	
	public void testTrustMarks()
		throws Exception {
		
		TrustMarkClaimsSet trustMarkClaimsSet_1 = new TrustMarkClaimsSet(
			new Issuer("https://tm_1.example.com"),
			RP.toSubject(),
			new TrustMarkID("tm_1"),
			IAT);
		TrustMarkClaimsSet trustMarkClaimsSet_2 = new TrustMarkClaimsSet(
			new Issuer("https://tm_2.example.com"),
			RP.toSubject(),
			new TrustMarkID("tm_2"),
			IAT);
		
		TrustMark tm_1 = TrustMark.sign(trustMarkClaimsSet_1, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());
		TrustMark tm_2 = TrustMark.sign(trustMarkClaimsSet_2, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());

		List<TrustMarkEntry> marks = new LinkedList<>();
		marks.add(new TrustMarkEntry(tm_1));
		marks.add(new TrustMarkEntry(tm_2));
		

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(RP, IAT, EXP, JWK_SET);
		stmt.setAuthorityHints(Collections.singletonList(TA));
		assertTrue(stmt.isEntityConfiguration());

		stmt.setRPMetadata(createRPMetadata());
		assertTrue(stmt.hasMetadata());
			
		stmt.setTrustMarks(marks);

		assertEquals(marks.get(0).getID(), stmt.getTrustMarks().get(0).getID());
		assertEquals(marks.get(0).getTrustMark().getSignedJWT().serialize(), stmt.getTrustMarks().get(0).getTrustMark().getSignedJWT().serialize());
		assertEquals(marks.get(1).getID(), stmt.getTrustMarks().get(1).getID());
		assertEquals(marks.get(1).getTrustMark().getSignedJWT().serialize(), stmt.getTrustMarks().get(1).getTrustMark().getSignedJWT().serialize());
		assertEquals(2, stmt.getTrustMarks().size());

		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();

		List<?> jsonArray = (List<?>)jwtClaimsSet.getClaim(EntityStatementClaimsSet.TRUST_MARKS_CLAIM_NAME);
		assertEquals(marks.get(0).getID(), TrustMarkEntry.parse(new JSONObject((Map<String, Object>) jsonArray.get(0))).getID());
		assertEquals(marks.get(0).getTrustMark().getSignedJWT().serialize(), TrustMarkEntry.parse(new JSONObject((Map<String, Object>) jsonArray.get(0))).getTrustMark().getSignedJWT().serialize());
		assertEquals(marks.get(1).getID(), TrustMarkEntry.parse(new JSONObject((Map<String, Object>) jsonArray.get(1))).getID());
		assertEquals(marks.get(1).getTrustMark().getSignedJWT().serialize(), TrustMarkEntry.parse(new JSONObject((Map<String, Object>) jsonArray.get(1))).getTrustMark().getSignedJWT().serialize());
		assertEquals(2, jsonArray.size());

		stmt = new EntityStatementClaimsSet(jwtClaimsSet);

		assertEquals(marks.get(0).getID(), stmt.getTrustMarks().get(0).getID());
		assertEquals(marks.get(0).getTrustMark().getSignedJWT().serialize(), stmt.getTrustMarks().get(0).getTrustMark().getSignedJWT().serialize());
		assertEquals(marks.get(1).getID(), stmt.getTrustMarks().get(1).getID());
		assertEquals(marks.get(1).getTrustMark().getSignedJWT().serialize(), stmt.getTrustMarks().get(1).getTrustMark().getSignedJWT().serialize());
		assertEquals(2, stmt.getTrustMarks().size());

		// Test set null
		stmt.setTrustMarks(null);
		assertNull(stmt.getTrustMarks());
	}


	public void testTrustMarkIssuers()
		throws Exception {

		Issuer tmIssuer_1 = new Issuer("https://tm_1.example.com");
		Issuer tmIssuer_2 = new Issuer("https://tm_2.example.com");

		TrustMarkID tm_1 = new TrustMarkID("tm_1");
		TrustMarkID tm_2 = new TrustMarkID("tm_2");

		Map<TrustMarkID, List<Issuer>> issuers = new HashMap<>();
		issuers.put(tm_1, Collections.singletonList(tmIssuer_1));
		issuers.put(tm_2, Collections.singletonList(tmIssuer_2));

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA, IAT, EXP, JWK_SET);
		stmt.setFederationEntityMetadata(createFederationEntityMetadata());
		assertTrue(stmt.isEntityConfiguration());

		assertNull(stmt.getTrustMarkIssuers());

		stmt.setTrustMarkIssuers(issuers);
		assertEquals(issuers, stmt.getTrustMarkIssuers());

		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();

		assertEquals(issuers.toString(), jwtClaimsSet.getJSONObjectClaim(EntityStatementClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME).toString());
		assertEquals(2, jwtClaimsSet.getJSONObjectClaim(EntityStatementClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME).size());

		stmt = new EntityStatementClaimsSet(jwtClaimsSet);

		assertEquals(issuers, stmt.getTrustMarkIssuers());

		stmt.setTrustMarkIssuers(null);
		assertNull(stmt.getTrustMarkIssuers());
	}


	public void testTrustMarkIssuers_parse_skipIllegalEntry()
		throws Exception {

		Issuer tmIssuer_1 = new Issuer("https://tm_1.example.com");
		Issuer tmIssuer_2 = new Issuer("https://tm_2.example.com");

		TrustMarkID tm_1 = new TrustMarkID("tm_1");
		TrustMarkID tm_2 = new TrustMarkID("tm_2");

		Map<TrustMarkID, List<Issuer>> issuers = new HashMap<>();
		issuers.put(tm_1, Collections.singletonList(tmIssuer_1));
		issuers.put(tm_2, Collections.singletonList(tmIssuer_2));

		EntityStatementClaimsSet stmt = new EntityStatementClaimsSet(TA, IAT, EXP, JWK_SET);
		stmt.setFederationEntityMetadata(createFederationEntityMetadata());
		assertTrue(stmt.isEntityConfiguration());

		assertNull(stmt.getTrustMarkIssuers());

		stmt.setTrustMarkIssuers(issuers);
		assertEquals(issuers, stmt.getTrustMarkIssuers());

		JWTClaimsSet jwtClaimsSet = stmt.toJWTClaimsSet();

		assertEquals(issuers.toString(), jwtClaimsSet.getJSONObjectClaim(EntityStatementClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME).toString());
		assertEquals(2, jwtClaimsSet.getJSONObjectClaim(EntityStatementClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME).size());

		stmt = new EntityStatementClaimsSet(jwtClaimsSet);

		assertEquals(issuers, stmt.getTrustMarkIssuers());

		stmt.setTrustMarkIssuers(null);
		assertNull(stmt.getTrustMarkIssuers());
	}


	public void testGetJWKSet_parseException() {

		Issuer iss = new Issuer("https://abc-federation.c2id.com");
		Subject sub = new Subject("https://op.c2id.com");

		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(iss, sub, IAT, EXP, null);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, new JSONObject());

		assertNull(claimsSet.getJWKSet());
	}


	public void testAuthorityHints() throws ParseException {

		Issuer iss = OP.toIssuer();
		Subject sub = OP.toSubject();

		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(iss, sub, IAT, EXP, JWK_SET);
		claimsSet.setOPMetadata(createOPMetadata());

		assertNull(claimsSet.getAuthorityHints());

		// one
		EntityID authority_1 = new EntityID("https://ta.c2id.com");
		claimsSet.setAuthorityHints(Collections.singletonList(authority_1));
		assertEquals(Collections.singletonList(authority_1), claimsSet.getAuthorityHints());

		// two
		EntityID authority_2 = new EntityID("https://ta.example.com");
		claimsSet.setAuthorityHints(Arrays.asList(authority_1, authority_2));
		assertEquals(Arrays.asList(authority_1, authority_2), claimsSet.getAuthorityHints());

		// serialise and parse
		assertEquals(claimsSet.toJWTClaimsSet() ,new EntityStatementClaimsSet(claimsSet.toJWTClaimsSet()).toJWTClaimsSet());

		// delete with null
		claimsSet.setAuthorityHints(null);
		assertNull(claimsSet.getAuthorityHints());

		// delete with []
		claimsSet.setAuthorityHints(Collections.<EntityID>emptyList());
		assertNull(claimsSet.getAuthorityHints());
	}


	public void testTrustMarkOwners() throws Exception {

		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(TA, IAT, EXP, JWK_SET);
		claimsSet.setFederationEntityMetadata(createFederationEntityMetadata());
		assertTrue(claimsSet.isEntityConfiguration());

		assertNull(claimsSet.getTrustMarkOwners());

		TrustMarkID tmID_1 = new TrustMarkID("tm-1");
		TrustMarkID tmID_2 = new TrustMarkID("tm-2");

		TrustMarkOwner tmOwner_1 = new TrustMarkOwner(
			new Subject("https://tm-owner-1.example.com"),
			JWK_SET);
		TrustMarkOwner tmOwner_2 = new TrustMarkOwner(
			new Subject("https://tm-owner-2.example.com"),
			JWK_SET);

		Map<TrustMarkID, TrustMarkOwner> tmOwners = new LinkedHashMap<>();
		tmOwners.put(tmID_1, tmOwner_1);
		tmOwners.put(tmID_2, tmOwner_2);

		claimsSet.setTrustMarkOwners(tmOwners);

		assertEquals(tmOwners, claimsSet.getTrustMarkOwners());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		JSONObject tmOwnersJSONObject = new JSONObject(jwtClaimsSet.getJSONObjectClaim(EntityStatementClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME));

		JSONObject tmOwnerJSONObject_1 = JSONObjectUtils.getJSONObject(tmOwnersJSONObject, "tm-1");
		assertEquals(tmOwner_1.getSubject().getValue(), tmOwnerJSONObject_1.get("sub"));
		assertEquals(JWK_SET.toJSONObject(), tmOwnerJSONObject_1.get("jwks"));

		JSONObject tmOwnerJSONObject_2 = JSONObjectUtils.getJSONObject(tmOwnersJSONObject, "tm-2");
		assertEquals(tmOwner_2.getSubject().getValue(), tmOwnerJSONObject_2.get("sub"));
		assertEquals(JWK_SET.toJSONObject(), tmOwnerJSONObject_2.get("jwks"));

		assertEquals(2, tmOwnersJSONObject.size());

		// Parse and serialise
		claimsSet = new EntityStatementClaimsSet(jwtClaimsSet);
		assertEquals(tmOwners, claimsSet.getTrustMarkOwners());
	}


	public void testTrustMarkOwners_remove() throws ParseException {

		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(TA, IAT, EXP, JWK_SET);
		claimsSet.setFederationEntityMetadata(createFederationEntityMetadata());
		assertTrue(claimsSet.isEntityConfiguration());

		assertNull(claimsSet.getTrustMarkOwners());

		TrustMarkID tmID_1 = new TrustMarkID("tm-1");
		TrustMarkID tmID_2 = new TrustMarkID("tm-2");

		TrustMarkOwner tmOwner_1 = new TrustMarkOwner(
			new Subject("https://tm-owner-1.example.com"),
			JWK_SET);
		TrustMarkOwner tmOwner_2 = new TrustMarkOwner(
			new Subject("https://tm-owner-2.example.com"),
			JWK_SET);

		Map<TrustMarkID, TrustMarkOwner> tmOwners = new LinkedHashMap<>();
		tmOwners.put(tmID_1, tmOwner_1);
		tmOwners.put(tmID_2, tmOwner_2);

		claimsSet.setTrustMarkOwners(tmOwners);

		assertEquals(tmOwners, claimsSet.getTrustMarkOwners());

		// remove
		claimsSet.setTrustMarkOwners(null);

		assertNull(claimsSet.getTrustMarkOwners());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		assertNull(jwtClaimsSet.getClaim(EntityStatementClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME));
	}


	public void testTrustMarkOwners_parse_skipIllegalEntry() {

		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(TA, IAT, EXP, JWK_SET);
		claimsSet.setFederationEntityMetadata(createFederationEntityMetadata());
		assertTrue(claimsSet.isEntityConfiguration());

		assertNull(claimsSet.getTrustMarkOwners());

		TrustMarkID tmID_1 = new TrustMarkID("tm-1");
		TrustMarkID tmID_2 = new TrustMarkID("tm-2");

		TrustMarkOwner tmOwner_1 = new TrustMarkOwner(
			new Subject("https://tm-owner-1.example.com"),
			JWK_SET);

		JSONObject tmOwnersJSONObject = new JSONObject();
		tmOwnersJSONObject.put(tmID_1.getValue(), tmOwner_1.toJSONObject());
		tmOwnersJSONObject.put(tmID_2.getValue(), new JSONObject()); // illegal TM owner

		claimsSet.setClaim(EntityStatementClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME, tmOwnersJSONObject);

		Map<TrustMarkID, TrustMarkOwner> tmOwners = claimsSet.getTrustMarkOwners();
		assertEquals(tmOwner_1, tmOwners.get(tmID_1));
		assertEquals(1, tmOwners.size());
	}


	public void testSourceEndpoint() throws ParseException {

		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(TA.toIssuer(), OP.toSubject(), IAT, EXP, JWK_SET);
		assertNull(claimsSet.getSourceEndpointURI());
		URI sourceURI = URI.create(TA + "/fed/fetch");
		claimsSet.setSourceEndpointURI(sourceURI);
		assertEquals(sourceURI, claimsSet.getSourceEndpointURI());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		assertEquals(claimsSet.toJSONObject(), new EntityStatementClaimsSet(jwtClaimsSet).toJSONObject());
	}


	public void testSourceEndpoint_parseException() {

		EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(TA.toIssuer(), OP.toSubject(), IAT, EXP, JWK_SET);
		// claim must be string
		claimsSet.setClaim(ExplicitClientRegistrationClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME, new JSONObject());
		assertNull(claimsSet.getSourceEndpointURI());
	}


	public void testConstructor_rejectNullIssuer_asEntityID() {

		try {
			new EntityStatementClaimsSet(
				null,
				new EntityID("https://op.example.com"),
				new Date(),
				new Date(),
				null
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}


	public void testConstructor_rejectNullSubject_asEntityID() {

		try {
			new EntityStatementClaimsSet(
				new EntityID("https://fed.example.com"),
				null,
				new Date(),
				new Date(),
				null
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}


	public void testConstructor_rejectNullIssueTime() {

		try {
			new EntityStatementClaimsSet(
				new EntityID("https://fed.example.com"),
				new EntityID("https://op.example.com"),
				null,
				new Date(),
				null
			);
			fail();
		} catch (NullPointerException e) {
			assertEquals("The iat must not be null", e.getMessage());
		}
	}


	public void testConstructor_rejectNullExpirationTime() {

		try {
			new EntityStatementClaimsSet(
				new EntityID("https://fed.example.com"),
				new EntityID("https://op.example.com"),
				new Date(),
				null,
				null
			);
			fail();
		} catch (NullPointerException e) {
			assertEquals("The exp must not be null", e.getMessage());
		}
	}


	public void testConstructor_rejectNullIssuer() {

		try {
			new EntityStatementClaimsSet(
				null,
				new Subject("https://op.example.com"),
				new Date(),
				new Date(),
				null
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}


	public void testConstructor_rejectNullSubject() {

		try {
			new EntityStatementClaimsSet(
				new Issuer("https://fed.example.com"),
				null,
				new Date(),
				new Date(),
				null
			);
			fail();
		} catch (NullPointerException e) {
			// ok
		}
	}


	public void testValidate_missingMinimumRequiredClaims() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid iss", e.getMessage());
		}
	}


	public void testValidate_missingJWKs() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, OP.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Missing or invalid jwks", e.getMessage());
		}
	}


	public void testValidate_emptyJWKs() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, OP.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, new JWKSet().toJSONObject());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("The jwks must not be empty", e.getMessage());
		}
	}


	public void testValidate_jwksMustContainPublicKeysOnly() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, OP.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, new JWKSet(RSA_JWK).toJSONObject(false));

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("The jwks must contain public keys only", e.getMessage());
		}
	}


	public void testValidate_EC_metadataRequired() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, OP.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, JWK_SET.toJSONObject());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Entity configuration requires metadata", e.getMessage());
		}
	}


	public void testValidate_SS_mustNotIncludeAuthorityHints() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, TA.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, JWK_SET.toJSONObject());
		claimsSet.setClaim(EntityStatementClaimsSet.AUTHORITY_HINTS_CLAIM_NAME, Collections.singletonList(TA.getValue()));

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Subordinate statement must not include authority_hints", e.getMessage());
		}
	}


	public void testValidate_EC_mustNotIncludeMetadataPolicy() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, OP.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, JWK_SET.toJSONObject());

		JSONObject metadataJSONObject = new JSONObject();
		metadataJSONObject.put(EntityType.OPENID_PROVIDER.getValue(), createOPMetadata().toJSONObject());
		claimsSet.setClaim(EntityStatementClaimsSet.METADATA_CLAIM_NAME, metadataJSONObject);

		claimsSet.setClaim(EntityStatementClaimsSet.METADATA_POLICY_CLAIM_NAME, createOPMetadataPolicy());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Entity configuration must not include metadata_policy", e.getMessage());
		}
	}


	public void testValidate_EC_mustNotIncludeMetadataPolicyCrit() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, OP.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, JWK_SET.toJSONObject());

		JSONObject metadataJSONObject = new JSONObject();
		metadataJSONObject.put(EntityType.OPENID_PROVIDER.getValue(), createOPMetadata().toJSONObject());
		claimsSet.setClaim(EntityStatementClaimsSet.METADATA_CLAIM_NAME, metadataJSONObject);

		claimsSet.setClaim(EntityStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME, Collections.singletonList(LTEOperator.NAME.getValue()));

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Entity configuration must not include metadata_policy_crit", e.getMessage());
		}
	}


	public void testValidate_SS_mustNotIncludeTrustMarkIssuers() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, TA.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, JWK_SET.toJSONObject());

		JSONObject trustMarkIssuersJSONObject = new JSONObject();
		trustMarkIssuersJSONObject.put("tm-1", Collections.singletonList(TA.getValue()));
		claimsSet.setClaim(EntityStatementClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME, trustMarkIssuersJSONObject);

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Subordinate statement must not include trust_mark_issuers", e.getMessage());
		}
	}


	public void testValidate_SS_mustNotIncludeTrustMarkOwners() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, TA.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, JWK_SET.toJSONObject());

		JSONObject trustMarkOwnersJSONObject = new JSONObject();
		JSONObject tmJSONObject_1 = new JSONObject();
		tmJSONObject_1.put("sub", "https://tm_1.example.com");
		tmJSONObject_1.put("jwks", JWK_SET.toJSONObject());
		trustMarkOwnersJSONObject.put("tm-1", tmJSONObject_1);
		claimsSet.setClaim(EntityStatementClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME, trustMarkOwnersJSONObject);

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Subordinate statement must not include trust_mark_owners", e.getMessage());
		}
	}


	public void testValidate_EC_mustNotIncludeSourceEndpoint() throws ParseException {

		ClaimsSet claimsSet = new ClaimsSet();
		claimsSet.setClaim(EntityStatementClaimsSet.ISS_CLAIM_NAME, OP.toIssuer().getValue());
		claimsSet.setClaim(EntityStatementClaimsSet.SUB_CLAIM_NAME, OP.toSubject().getValue());
		claimsSet.setDateClaim(EntityStatementClaimsSet.IAT_CLAIM_NAME, IAT);
		claimsSet.setDateClaim(EntityStatementClaimsSet.EXP_CLAIM_NAME, EXP);
		claimsSet.setClaim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, JWK_SET.toJSONObject());

		JSONObject metadataJSONObject = new JSONObject();
		metadataJSONObject.put(EntityType.OPENID_PROVIDER.getValue(), createOPMetadata().toJSONObject());
		claimsSet.setClaim(EntityStatementClaimsSet.METADATA_CLAIM_NAME, metadataJSONObject);

		claimsSet.setClaim(EntityStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME, URI.create(TA.getValue() + "/fed/fetch").toString());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

		try {
			new EntityStatementClaimsSet(jwtClaimsSet);
			fail();
		} catch (ParseException e) {
			assertEquals("Entity configuration must not include source_endpoint", e.getMessage());
		}
	}
}
