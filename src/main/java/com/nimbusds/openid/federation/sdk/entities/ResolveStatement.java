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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationJWT;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Resolve statement.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.3.2.
 * </ul>
 */
@Immutable
public final class ResolveStatement extends OpenIDFederationJWT {
	
	
	/**
	 * The JOSE object type ({@code resolve-response+jwt}).
	 */
	public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("resolve-response+jwt");
	
	
	/**
	 * The content type ({@code application/resolve-response+jwt}).
	 */
	public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());
	
	
	/**
	 * Creates a new resolve statement.
	 *
	 * @param jwt       The resolve statement as signed JWT. Must not be
	 *                  {@code null}.
	 * @param claimsSet The resolve statement claims set. Must not be
	 *                  {@code null}.
	 */
	private ResolveStatement(final SignedJWT jwt,
				 final ResolveStatementClaimsSet claimsSet) {

		super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
	}
	
	
	@Override
	public ResolveStatementClaimsSet getClaimsSet() {
		return (ResolveStatementClaimsSet) super.getClaimsSet();
	}
	
	
	/**
	 * Signs the specified resolve statement claims set.
	 *
	 * @param claimsSet  The resolve statement claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must contain a key ID.
	 *                   Must not be {@code null}.
	 *
	 * @return The signed resolve statement.
	 *
	 * @throws JOSEException If signing failed.
	 */
	public static ResolveStatement sign(final ResolveStatementClaimsSet claimsSet,
					    final JWK signingJWK)
		throws JOSEException {
		
		return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
	}
	
	
	/**
	 * Signs the specified resolve statement claims set.
	 *
	 * @param claimsSet  The resolve statement claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must contain a key ID and
	 *                   not be {@code null}.
	 * @param jwsAlg     The signing algorithm. Must be supported by the
	 *                   JWK and not {@code null}.
	 *
	 * @return The signed resolve statement.
	 *
	 * @throws JOSEException If signing failed.
	 */
	public static ResolveStatement sign(final ResolveStatementClaimsSet claimsSet,
					    final JWK signingJWK,
					    final JWSAlgorithm jwsAlg)
		throws JOSEException {
		
		try {
			return new ResolveStatement(
				JWTUtils.sign(
					signingJWK,
					jwsAlg,
					JOSE_OBJECT_TYPE,
					claimsSet.toJWTClaimsSet()),
				claimsSet);
		} catch (ParseException e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}
	
	
	/**
	 * Parses a resolve statement.
	 *
	 * @param jwt The resolve statement as a signed JWT. Must not be
	 *                   {@code null}.
	 *
	 * @return The resolve statement.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static ResolveStatement parse(final SignedJWT jwt)
		throws ParseException {

		try {
			JWTUtils.ensureTypeAndKeyIDPresent(jwt.getHeader(), JOSE_OBJECT_TYPE);
			return new ResolveStatement(
				jwt,
				new ResolveStatementClaimsSet(
					JWTUtils.parseSignedJWTClaimsSet(jwt)
				)
			);
		} catch (ParseException e) {
			throw new ParseException("Invalid resolve statement: " + e.getMessage(), e);
		}
	}
	
	
	/**
	 * Parses a resolve statement.
	 *
	 * @param jwtString The resolve statement as a signed JWT string. Must
	 *                  not be {@code null}.
	 *
	 * @return The resolve statement.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static ResolveStatement parse(final String jwtString)
		throws ParseException {
		
		try {
			return parse(SignedJWT.parse(jwtString));
		} catch (java.text.ParseException e) {
			throw new ParseException("Invalid resolve statement: " + e.getMessage(), e);
		}
	}
}
