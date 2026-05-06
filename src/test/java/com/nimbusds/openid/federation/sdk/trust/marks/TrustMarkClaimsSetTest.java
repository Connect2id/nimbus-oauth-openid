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

package com.nimbusds.openid.federation.sdk.trust.marks;


import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkDelegation;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkDelegationClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkID;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Date;


public class TrustMarkClaimsSetTest extends TestCase {


	private static final Issuer ISS = new Issuer("https://federation.com");
	private static final Subject SUB = new Subject("https://op.c2id.com");
	private static final TrustMarkID ID = new TrustMarkID("https://federation.com/mark.jpg");
	private static final Date NOW = DateUtils.nowWithSecondsPrecision();
	private static final Date IAT = NOW;
	private static final URI LOGO_URI = URI.create("https://federation.com/mark.jpg");
	private static final Date EXP = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW) + 3600);
	private static final URI REF = URI.create("https://federation/ref/123");
	private static final TrustMarkDelegation DELEGATION;

	static {
		TrustMarkDelegationClaimsSet delegationClaimsSet = new TrustMarkDelegationClaimsSet(
			new Issuer("https://acme.example.com/accreditations"),
			SUB,
			ID,
			IAT);
		try {
			DELEGATION = TrustMarkDelegation.sign(
				delegationClaimsSet,
				new RSAKeyGenerator(2048)
					.keyUse(KeyUse.SIGNATURE)
					.keyIDFromThumbprint(true)
					.generate());
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}



	public void testConstants() {

		assertEquals("id", TrustMarkClaimsSet.ID_CLAIM_NAME);
		assertEquals("logo_uri", TrustMarkClaimsSet.LOGO_URI_CLAIM_NAME);
		assertEquals("exp", TrustMarkClaimsSet.EXP_CLAIM_NAME);
		assertEquals("ref", TrustMarkClaimsSet.REF_CLAIM_NAME);
		assertEquals("delegation", TrustMarkClaimsSet.DELEGATION_CLAIM_NAME);
	}


	public void testStandardClaimNames() {

		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("iss"));
		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("sub"));
		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("id"));
		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("iat"));
		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("logo_uri"));
		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("exp"));
		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("ref"));
		assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("delegation"));
		assertEquals(8, TrustMarkClaimsSet.getStandardClaimNames().size());
	}


	public void testRequiredClaimNames() {

		assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("iss"));
		assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("sub"));
		assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("id"));
		assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("iat"));
		assertEquals(4, TrustMarkClaimsSet.getRequiredClaimNames().size());
	}
	

	public void testExample_selfSignedCertificationMark()
		throws Exception {
		
		String json = "{" +
			"\"iss\": \"https://example.com/op\"," +
			"\"sub\": \"https://example.com/op\"," +
			"\"iat\": 1579621160," +
			"\"id\": \"https://openid.net/certification/op\"," +
			"\"logo_uri\": \"https://openid.net/wordpress-content/uploads/2016/05/oid-l-certification-mark-l-cmyk-150dpi-90mm.jpg\"," +
			"\"ref\": \"https://openid.net/wordpress-content/uploads/2015/09/RolandHedberg-pyoidc-0.7.7-Basic-26-Sept-2015.zip\"" +
			"}";
		
		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));
		
		assertEquals(new Issuer("https://example.com/op"), claimsSet.getIssuer());
		assertEquals(new Subject("https://example.com/op"), claimsSet.getSubject());
		assertEquals(1579621160L, claimsSet.getIssueTime().getTime() / 1000L);
		assertEquals(new TrustMarkID("https://openid.net/certification/op"), claimsSet.getID());
		assertEquals(new URI("https://openid.net/wordpress-content/uploads/2016/05/oid-l-certification-mark-l-cmyk-150dpi-90mm.jpg"), claimsSet.getLogoURI());
		assertEquals(new URI("https://openid.net/wordpress-content/uploads/2015/09/RolandHedberg-pyoidc-0.7.7-Basic-26-Sept-2015.zip"), claimsSet.getReference());
		assertEquals(6, claimsSet.toJSONObject().size());
	}
	

	public void testExample_cieTrustMark()
		throws Exception {
		
		String json = "{" +
			"\"id\":\"https://federation.id/openid_relying_party/public/\"," +
			"\"iss\": \"https://trust-anchor.gov.id\"," +
			"\"sub\": \"https://rp.cie.id\"," +
			"\"iat\": 1579621160," +
			"\"organization_name\": \"Organization name\"," +
			"\"policy_uri\": \"https://rp.cie.id/privacy_policy\"," +
			"\"tos_uri\": \"https://rp.cie.id/info_policy\"," +
			"\"service_documentation\": \"https://rp.cie.id/api/v1/get/services\"," +
			"\"ref\": \"https://rp.cie.id/documentation/manuale_operativo.pdf\"" +
			"}";
		
		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));
		
		assertEquals(new TrustMarkID("https://federation.id/openid_relying_party/public/"), claimsSet.getID());
		assertEquals(new Issuer("https://trust-anchor.gov.id"), claimsSet.getIssuer());
		assertEquals(new Subject("https://rp.cie.id"), claimsSet.getSubject());
		assertEquals(1579621160, claimsSet.getIssueTime().getTime() / 1000L);
		assertEquals("Organization name", claimsSet.getStringClaim("organization_name"));
		assertEquals(new URI("https://rp.cie.id/privacy_policy"), claimsSet.getURIClaim("policy_uri"));
		assertEquals(new URI("https://rp.cie.id/info_policy"), claimsSet.getURIClaim("tos_uri"));
		assertEquals(new URI("https://rp.cie.id/api/v1/get/services"), claimsSet.getURIClaim("service_documentation"));
		assertEquals(new URI("https://rp.cie.id/documentation/manuale_operativo.pdf"), claimsSet.getReference());
		assertEquals(9, claimsSet.toJSONObject().size());
	}
	

	public void testExample_cieUnderAgeTrustMark()
		throws Exception {
		
		String json = "{" +
			"\"id\":\"https://federation.id/openid_relying_party/private/under-age\"," +
			"\"iss\": \"https://trust-anchor.gov.id\"," +
			"\"sub\": \"https://rp.cie.id\"," +
			"\"iat\": 1579621160," +
			"\"organization_name\": \"Organization name\"," +
			"\"policy_uri\": \"https://rp.cie.id/privacy_policy\"," +
			"\"tos_uri\": \"https://rp.cie.id/info_policy\"" +
			"}";
		
		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));
		
		assertEquals(new TrustMarkID("https://federation.id/openid_relying_party/private/under-age"), claimsSet.getID());
		assertEquals(new Issuer("https://trust-anchor.gov.id"), claimsSet.getIssuer());
		assertEquals(new Subject("https://rp.cie.id"), claimsSet.getSubject());
		assertEquals(1579621160, claimsSet.getIssueTime().getTime() / 1000L);
		assertEquals("Organization name", claimsSet.getStringClaim("organization_name"));
		assertEquals(new URI("https://rp.cie.id/privacy_policy"), claimsSet.getURIClaim("policy_uri"));
		assertEquals(new URI("https://rp.cie.id/info_policy"), claimsSet.getURIClaim("tos_uri"));
		assertEquals(7, claimsSet.toJSONObject().size());
	}
	
	
	public void testExample_3rdPartyAccreditation()
		throws Exception {
		
		String json = "{" +
			"\"iss\": \"https://swamid.sunet.se\"," +
			"\"sub\": \"https://umu.se/op\"," +
			"\"iat\": 1577833200," +
			"\"exp\": 1609369200," +
			"\"id\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"" +
			"}";
		
		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));
		
		assertEquals(new Issuer("https://swamid.sunet.se"), claimsSet.getIssuer());
		assertEquals(new Subject("https://umu.se/op"), claimsSet.getSubject());
		assertEquals(1577833200L, claimsSet.getIssueTime().getTime() / 1000);
		assertEquals(1609369200, claimsSet.getExpirationTime().getTime() / 1000);
		assertEquals(new TrustMarkID("https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf"), claimsSet.getID());
		assertEquals(5, claimsSet.toJSONObject().size());
	}
	
	
	public void testMinimal()
		throws Exception {
		
		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, ID, IAT);
		
		assertEquals(ISS, claimsSet.getIssuer());
		assertEquals(SUB, claimsSet.getSubject());
		assertEquals(ID, claimsSet.getID());
		assertEquals(IAT, claimsSet.getIssueTime());
		assertNull(claimsSet.getLogoURI());
		assertNull(claimsSet.getExpirationTime());
		assertNull(claimsSet.getReference());
		assertNull(claimsSet.getDelegation());

		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();
		
		assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
		assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
		assertEquals(ID.getValue(), jwtClaimsSet.getStringClaim("id"));
		assertEquals(IAT, jwtClaimsSet.getIssueTime());
		
		assertEquals(4, jwtClaimsSet.getClaims().size());
		
		claimsSet = new TrustMarkClaimsSet(jwtClaimsSet);
		
		assertEquals(ISS, claimsSet.getIssuer());
		assertEquals(SUB, claimsSet.getSubject());
		assertEquals(ID, claimsSet.getID());
		assertEquals(IAT, claimsSet.getIssueTime());
		assertNull(claimsSet.getLogoURI());
		assertNull(claimsSet.getExpirationTime());
		assertNull(claimsSet.getReference());
		assertNull(claimsSet.getDelegation());
	}
	
	
	public void testFullySpecified()
		throws Exception {
		
		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, ID, IAT);
		claimsSet.setLogoURI(LOGO_URI);
		claimsSet.setReference(REF);
		claimsSet.setExpirationTime(EXP);
		claimsSet.setDelegation(DELEGATION);
		
		assertEquals(ISS, claimsSet.getIssuer());
		assertEquals(SUB, claimsSet.getSubject());
		assertEquals(ID, claimsSet.getID());
		assertEquals(IAT, claimsSet.getIssueTime());
		assertEquals(LOGO_URI, claimsSet.getLogoURI());
		assertEquals(EXP, claimsSet.getExpirationTime());
		assertEquals(REF, claimsSet.getReference());
		assertEquals(DELEGATION.getSignedJWT().serialize(), claimsSet.getDelegation().getSignedJWT().serialize());
		
		JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();
		
		assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
		assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
		assertEquals(ID.getValue(), jwtClaimsSet.getStringClaim("id"));
		assertEquals(IAT, jwtClaimsSet.getIssueTime());
		assertEquals(LOGO_URI, jwtClaimsSet.getURIClaim("logo_uri"));
		assertEquals(EXP, jwtClaimsSet.getExpirationTime());
		assertEquals(REF, jwtClaimsSet.getURIClaim("ref"));
		
		assertEquals(8, jwtClaimsSet.getClaims().size());
		
		claimsSet = new TrustMarkClaimsSet(jwtClaimsSet);
		
		assertEquals(ISS, claimsSet.getIssuer());
		assertEquals(SUB, claimsSet.getSubject());
		assertEquals(ID, claimsSet.getID());
		assertEquals(IAT, claimsSet.getIssueTime());
		assertEquals(LOGO_URI, claimsSet.getLogoURI());
		assertEquals(EXP, claimsSet.getExpirationTime());
		assertEquals(REF, claimsSet.getReference());
		assertEquals(DELEGATION.getSignedJWT().serialize(), claimsSet.getDelegation().getSignedJWT().serialize());
	}


	public void testParse_missingRequiredClaims() throws Exception {

		String json =
			"{" +
			"  \"iss\": \"https://swamid.se\"," +
			"  \"sub\": \"https://umu.se/op\"," +
			"  \"iat\": 1577833200," +
			"  \"id\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"" +
			"}";

		JSONObject jsonObject = JSONObjectUtils.parse(json);

		assertTrue(jsonObject.keySet().containsAll(TrustMarkClaimsSet.getRequiredClaimNames()));

		// good
		new TrustMarkClaimsSet(JWTClaimsSet.parse(json));

		for (String claimName: jsonObject.keySet()) {

			JSONObject illegalJSONObject = new JSONObject(jsonObject);
			illegalJSONObject.remove(claimName);

			try {
				new TrustMarkClaimsSet(JWTClaimsSet.parse(illegalJSONObject));
				fail();
			} catch (ParseException e) {
				assertEquals("Missing " + claimName, e.getMessage());
			}
		}
	}


	public void testGetID_returnNullOnParseException() {

		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, ID, IAT);

		// break iss, illegal type
		claimsSet.setClaim("id", 123);

		assertNull(claimsSet.getID());
	}


	public void testGetID_returnNullOnMissing() {

		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, ID, IAT);

		// remove iss
		claimsSet.setClaim("id", null);

		assertFalse(claimsSet.toJSONObject().containsKey("id"));

		assertNull(claimsSet.getID());
	}


	public void testVerifier_INSTANCE() {

		assertEquals(
			TrustMarkClaimsSet.getRequiredClaimNames(),
			TrustMarkClaimsSet.Verifier.INSTANCE.getRequiredClaims()
		);

		assertTrue(TrustMarkClaimsSet.Verifier.INSTANCE.getProhibitedClaims().isEmpty());
	}


	public void testVerifier_INSTANCE_pass() throws Exception {

		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, ID, IAT);

		TrustMarkClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);
	}


	public void testVerifier_INSTANCE_expired() throws Exception {

		Date now = DateUtils.nowWithSecondsPrecision();
		Date oneDayAgo = new Date(now.getTime() - 24 * 3600 * 1000);
		Date oneHourAgo = new Date(now.getTime() - 3600 * 1000);

		Date iat = oneDayAgo;
		Date exp = oneHourAgo;

		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, ID, iat);

		TrustMarkClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);

		claimsSet.setExpirationTime(exp);

		try {
			TrustMarkClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);
			fail();
		} catch (BadJWTException e) {
			assertEquals("Expired JWT", e.getMessage());
		}
	}


	public void testVerifier_INSTANCE_iatAheadOfNow() throws Exception {

		Date now = DateUtils.nowWithSecondsPrecision();
		Date oneHourAhead = new Date(now.getTime() + 3600 * 1000);

		Date iat = oneHourAhead;

		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, ID, iat);

		try {
			TrustMarkClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);
			fail();
		} catch (BadJWTException e) {
			assertEquals("JWT issue time must be before the current time", e.getMessage());
		}
	}
}
