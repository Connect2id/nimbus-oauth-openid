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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.ResolveStatement;
import com.nimbusds.openid.federation.sdk.entities.ResolveStatementClaimsSet;
import com.nimbusds.openid.federation.sdk.registration.ClientRegistrationType;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import com.nimbusds.openid.federation.sdk.trust.TrustChainTest;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;


public class ResolveSuccessResponseTest extends TestCase {
	
	public static final RSAKey RSA_JWK;
	public static final JWKSet SIMPLE_JWK_SET;
	private static final Issuer ISS = new Issuer("https://abc-federation.c2id.com");
	private static final Subject SUB = new Subject("https://op.c2id.com");
	private static final Date NOW = new Date();
	private static final Date IAT = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW));
	private static final Date EXP = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW) + 3600);
	
	private static final OIDCProviderMetadata OP_METADATA = new OIDCProviderMetadata(
		new Issuer(SUB),
		Collections.singletonList(SubjectType.PAIRWISE),
		Collections.singletonList(ClientRegistrationType.AUTOMATIC),
		null,
		URI.create("https://op.c2id.com/jwks.jwt"),
		null);
	
	private static final Map<EntityType, JSONObject> METADATA = new HashMap<>();

	private static final TrustChain TRUST_CHAIN = TrustChainTest.createSampleTrustChain();
	
	static {
		try {
			RSA_JWK = new RSAKeyGenerator(2048)
				.keyIDFromThumbprint(true)
				.keyUse(KeyUse.SIGNATURE)
				.generate();
			SIMPLE_JWK_SET = new JWKSet(RSA_JWK.toPublicJWK());
		} catch (JOSEException e) {
			throw new RuntimeException(e);
		}
		METADATA.put(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
	}
	
	
	static ResolveStatement createSampleResolveStatement() {
		
		ResolveStatementClaimsSet claimsSet = new ResolveStatementClaimsSet(ISS, SUB, IAT, EXP, METADATA, TRUST_CHAIN);
		
		try {
			return ResolveStatement.sign(claimsSet, RSA_JWK);
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}
	
	
	public void testLifecycle() throws Exception {
		
		ResolveStatement statement = createSampleResolveStatement();
		
		ResolveSuccessResponse response = new ResolveSuccessResponse(statement);
		assertEquals(statement, response.getResolveStatement());
		assertTrue(response.indicatesSuccess());
		
		HTTPResponse httpResponse = response.toHTTPResponse();
		assertEquals(200, httpResponse.getStatusCode());
		assertEquals(ResolveStatement.CONTENT_TYPE, httpResponse.getEntityContentType());
		
		response = ResolveSuccessResponse.parse(httpResponse);
		assertEquals(statement.getSignedJWT().serialize(), response.getResolveStatement().getSignedJWT().serialize());
		assertTrue(response.indicatesSuccess());
	}
	
	
	public void testRejectNotOK() {
		
		try {
			ResolveSuccessResponse.parse(new HTTPResponse(400));
			fail();
		} catch (ParseException e) {
			assertEquals("Unexpected HTTP status code 400, must be [200]", e.getMessage());
		}
	}
}
