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

package com.nimbusds.openid.federation.sdk.registration;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityStatement;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.registration.ExplicitClientRegistration;
import com.nimbusds.openid.federation.sdk.registration.ExplicitClientRegistrationClaimsSet;
import junit.framework.TestCase;

import java.net.URI;
import java.util.Date;


public class ExplicitClientRegistrationTest extends TestCase {


	public static final RSAKey OP_RSA_JWK;

	public static final Base64URL OP_RSA_JWK_THUMBPRINT;

	public static final JWKSet OP_SIMPLE_JWK_SET;

	public static final Issuer OP_ISSUER = new Issuer("https://op.example.com");

	public static final Subject RP_SUBJECT = new Subject("https://rp.example.com");

	public static final OIDCClientInformation RP_INFO;
	
	
	static {
		try {
			OP_RSA_JWK = new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate();
			OP_RSA_JWK_THUMBPRINT = OP_RSA_JWK.computeThumbprint();
			OP_SIMPLE_JWK_SET = new JWKSet(OP_RSA_JWK.toPublicJWK());
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}

		OIDCClientMetadata clientMetadata = new OIDCClientMetadata();
		clientMetadata.setRedirectionURI(URI.create("https://rp.example.com/callback"));
		clientMetadata.applyDefaults();

		RP_INFO = new OIDCClientInformation(
			new ClientID("uizee4Ze"),
			DateUtils.nowWithSecondsPrecision(),
			clientMetadata,
			new Secret());
	}
	
	
	public static ExplicitClientRegistrationClaimsSet createRegistrationClaimsSet() {
		
		Date now = new Date();
		long nowTS = DateUtils.toSecondsSinceEpoch(now);
		Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
		Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + (3_600_1000 * 24L));
		
		EntityID trustAnchorID = new EntityID("https://federation.example.com");
		EntityID authorityHint = trustAnchorID;

		return new ExplicitClientRegistrationClaimsSet(
			OP_ISSUER,
			RP_SUBJECT,
			iat,
			exp,
			trustAnchorID,
			authorityHint,
			RP_INFO);
	}
	
	
	public void testTypeConstant() {
		
		assertEquals(new JOSEObjectType("entity-statement+jwt"), EntityStatement.JOSE_OBJECT_TYPE);
		assertEquals(new ContentType("application", "entity-statement+jwt"), EntityStatement.CONTENT_TYPE);
	}
	

	public void testLifeCycle_defaultJWSAlg() throws Exception {
		
		ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();

		ExplicitClientRegistration statement = ExplicitClientRegistration.sign(claimsSet, OP_RSA_JWK);

		assertEquals(RP_SUBJECT.getValue(), statement.getEntityID().getValue());
		assertEquals(claimsSet.toJWTClaimsSet().getClaims(), statement.getClaimsSet().toJWTClaimsSet().getClaims());
		
		JWSHeader jwsHeader = statement.getSignedJWT().getHeader();
		assertEquals(JWSAlgorithm.RS256, jwsHeader.getAlgorithm());
		assertEquals(EntityStatement.JOSE_OBJECT_TYPE, jwsHeader.getType());
		assertEquals(OP_RSA_JWK.getKeyID(), jwsHeader.getKeyID());
		assertEquals(3,  jwsHeader.toJSONObject().size());
		
		SignedJWT signedJWT = statement.getSignedJWT();
		assertEquals(claimsSet.toJWTClaimsSet().getClaims(), signedJWT.getJWTClaimsSet().getClaims());
		assertTrue(signedJWT.verify(new RSASSAVerifier(OP_RSA_JWK.toRSAPublicKey())));

		statement = ExplicitClientRegistration.parse(signedJWT.serialize());

		assertEquals(RP_SUBJECT.getValue(), statement.getEntityID().getValue());
		assertEquals(claimsSet.toJWTClaimsSet().getClaims(), statement.getClaimsSet().toJWTClaimsSet().getClaims());
		
		assertEquals(OP_RSA_JWK_THUMBPRINT, statement.verifySignature(OP_SIMPLE_JWK_SET));
	}
	

	public void testLifeCycle_explicitJWSAlg() throws Exception {
		
		ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
		
		ExplicitClientRegistration statement = ExplicitClientRegistration.sign(claimsSet, OP_RSA_JWK, JWSAlgorithm.RS512);
		
		assertEquals(RP_SUBJECT.getValue(), statement.getEntityID().getValue());
		assertEquals(claimsSet.toJWTClaimsSet().getClaims(), statement.getClaimsSet().toJWTClaimsSet().getClaims());
		
		JWSHeader jwsHeader = statement.getSignedJWT().getHeader();
		assertEquals(JWSAlgorithm.RS512, jwsHeader.getAlgorithm());
		assertEquals(EntityStatement.JOSE_OBJECT_TYPE, jwsHeader.getType());
		assertEquals(OP_RSA_JWK.getKeyID(), jwsHeader.getKeyID());
		assertEquals(3,  jwsHeader.toJSONObject().size());
		
		SignedJWT signedJWT = statement.getSignedJWT();
		assertEquals(claimsSet.toJWTClaimsSet().getClaims(), signedJWT.getJWTClaimsSet().getClaims());
		assertTrue(signedJWT.verify(new RSASSAVerifier(OP_RSA_JWK.toRSAPublicKey())));
		
		statement = ExplicitClientRegistration.parse(signedJWT.serialize());
		
		assertEquals(RP_SUBJECT.getValue(), statement.getEntityID().getValue());
		assertEquals(claimsSet.toJWTClaimsSet().getClaims(), statement.getClaimsSet().toJWTClaimsSet().getClaims());
		
		assertEquals(OP_RSA_JWK_THUMBPRINT, statement.verifySignature(OP_SIMPLE_JWK_SET));
	}
	
	
	public void testExpired() throws Exception {
		
		ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
		
		// Put exp in past
		long now = DateUtils.toSecondsSinceEpoch(new Date());
		long iat = now - 3600;
		long exp = now - 1800;
		JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
			.issueTime(DateUtils.fromSecondsSinceEpoch(iat))
			.expirationTime(DateUtils.fromSecondsSinceEpoch(exp))
			.build();
		
		claimsSet = new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
		
		ExplicitClientRegistration statement = ExplicitClientRegistration.sign(claimsSet, OP_RSA_JWK);
		
		try {
			ExplicitClientRegistration.parse(statement.getSignedJWT()).verifySignature(OP_SIMPLE_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("Expired JWT", e.getMessage());
		}
	}
	
	
	public void testInvalidSignature_missingTypeHeader() throws Exception {
		
		ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
		
		SignedJWT signedJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(OP_RSA_JWK.getKeyID()).build(),
			claimsSet.toJWTClaimsSet()
		);
		signedJWT.sign(new RSASSASigner(OP_RSA_JWK));
		
		try {
			ExplicitClientRegistration.parse(signedJWT.serialize()).verifySignature(OP_SIMPLE_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("JWT rejected: Invalid or missing JWT typ (type) header", e.getMessage());
		}
	}
	
	
	public void testInvalidSignature_invalidTypeHeader() throws Exception {
		
		ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
		
		SignedJWT signedJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID(OP_RSA_JWK.getKeyID()).build(),
			claimsSet.toJWTClaimsSet()
		);
		signedJWT.sign(new RSASSASigner(OP_RSA_JWK));
		
		try {
			ExplicitClientRegistration.parse(signedJWT.serialize()).verifySignature(OP_SIMPLE_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("JWT rejected: Invalid or missing JWT typ (type) header", e.getMessage());
		}
	}
	
	
	public void testInvalidSignature_noMatchingKey() throws Exception {
		
		ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
		
		RSAKey rsaJWK = new RSAKeyGenerator(2048)
			.keyIDFromThumbprint(true)
			.generate();
		
		SignedJWT signedJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256).type(EntityStatement.JOSE_OBJECT_TYPE).keyID(rsaJWK.getKeyID()).build(),
			claimsSet.toJWTClaimsSet()
		);
		signedJWT.sign(new RSASSASigner(rsaJWK));
		
		try {
			ExplicitClientRegistration.parse(signedJWT.serialize()).verifySignature(OP_SIMPLE_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("JWT rejected: Another JOSE algorithm expected, or no matching key(s) found", e.getMessage());
		}
	}
	
	
	public void testInvalidSignature_signature() throws Exception {
		
		ExplicitClientRegistrationClaimsSet claimsSet = createRegistrationClaimsSet();
		
		RSAKey rsaJWK = new RSAKeyGenerator(2048)
			.keyID(OP_RSA_JWK.getKeyID())
			.generate();
		
		SignedJWT signedJWT = new SignedJWT(
			new JWSHeader.Builder(JWSAlgorithm.RS256).type(EntityStatement.JOSE_OBJECT_TYPE).keyID(rsaJWK.getKeyID()).build(),
			claimsSet.toJWTClaimsSet()
		);
		signedJWT.sign(new RSASSASigner(rsaJWK)); // sign with non-registered key
		
		try {
			ExplicitClientRegistration.parse(signedJWT.serialize()).verifySignature(OP_SIMPLE_JWK_SET);
			fail();
		} catch (BadJOSEException e) {
			assertEquals("JWT rejected: Invalid signature", e.getMessage());
		}
	}
	
	
	public void testParseNotJWT() {
		
		try {
			ExplicitClientRegistration.parse("invalid-jwt");
			fail();
		} catch (ParseException e) {
			assertEquals("Invalid explicit client registration statement: Invalid serialized unsecured/JWS/JWE object: Missing part delimiters", e.getMessage());
		}
	}
}
