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

package com.nimbusds.openid.connect.sdk.federation.trust.marks;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Trust mark delegation.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public final class TrustMarkDelegation {


	/**
	 * The trust mark delegation JOSE object type
	 * ({@code trust-mark-delegation+jwt}).
	 */
	public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("trust-mark-delegation+jwt");


	/**
	 * The trust mark delegation content type
	 * ({@code application/trust-mark-delegation+jwt}).
	 */
	public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


	/**
	 * The trust mark delegation as signed JWT.
	 */
	private final SignedJWT jwt;


	/**
	 * The trust mark delegation claims set.
	 */
	private final TrustMarkDelegationClaimsSet claimsSet;


	/**
	 * Creates a new trust mark delegation.
	 *
	 * @param jwt       The trust mark delegation as signed JWT. Must not
	 *                  be {@code null}.
	 * @param claimsSet The trust mark delegation claims set. Must not be
	 *                  {@code null}.
	 */
	private TrustMarkDelegation(final SignedJWT jwt,
                                    final TrustMarkDelegationClaimsSet claimsSet) {
		
		this.jwt = JWTUtils.requireSigned(jwt);
		this.claimsSet = Objects.requireNonNull(claimsSet);
	}
	
	
	/**
	 * Returns the signed JWT.
	 *
	 * @return The trust mark delegation as signed JWT.
	 */
	public SignedJWT getSignedJWT() {
		return jwt;
	}
	
	
	/**
	 * Returns the trust mark delegation claims set.
	 *
	 * @return The trust mark delegation claims set.
	 */
	public TrustMarkDelegationClaimsSet getClaimsSet() {
		return claimsSet;
	}
	
	
	/**
	 * Verifies the JWT signature and checks its type, issue and
	 * expiration times.
	 *
	 * @param jwkSet The JWK set to use for the signature verification.
	 *               Must not be {@code null}.
	 *
	 * @return The SHA-256 thumbprint of the key used to successfully
	 *         verify the signature.
	 *
	 * @throws BadJOSEException If the signature is invalid or the JWT
	 *                          claims verification failed.
	 * @throws JOSEException    On an internal JOSE exception.
	 */
	public Base64URL verifySignature(final JWKSet jwkSet)
		throws BadJOSEException, JOSEException {
		
		return JWTUtils.verifySignature(
			jwt,
			JOSE_OBJECT_TYPE,
			TrustMarkDelegationClaimsSet.Verifier.INSTANCE,
			jwkSet);
	}
	
	
	/**
	 * Signs the specified trust mark delegation claims set.
	 *
	 * @param claimsSet  The trust mark delegation claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must be contained in the
	 *                   entity JWK set and not {@code null}.
	 *
	 * @return The signed trust mark delegation.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static TrustMarkDelegation sign(final TrustMarkDelegationClaimsSet claimsSet,
                                               final JWK signingJWK)
		throws JOSEException {
		
		return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
	}
	
	
	/**
	 * Signs the specified trust mark delegation claims set.
	 *
	 * @param claimsSet  The trust mark delegation claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must not be {@code null}.
	 * @param jwsAlg     The signing algorithm. Must be supported by the
	 *                   JWK and not {@code null}.
	 *
	 * @return The signed trust mark delegation.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static TrustMarkDelegation sign(final TrustMarkDelegationClaimsSet claimsSet,
                                               final JWK signingJWK,
                                               final JWSAlgorithm jwsAlg)
		throws JOSEException {
		
		try {
			return new TrustMarkDelegation(
				JWTUtils.sign(
					signingJWK,
					false,
					jwsAlg,
					JOSE_OBJECT_TYPE,
					claimsSet.toJWTClaimsSet()),
				claimsSet);
		} catch (ParseException e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}
	
	
	/**
	 * Parses a trust mark delegation.
	 *
	 * @param jwt The trust mark delegation as a signed JWT. Must not be
	 *            {@code null}.
	 *
	 * @return The trust mark delegation.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static TrustMarkDelegation parse(final SignedJWT jwt)
		throws ParseException {
		
		return new TrustMarkDelegation(jwt, new TrustMarkDelegationClaimsSet(JWTUtils.parseSignedJWTClaimsSet(jwt)));
	}
	
	
	/**
	 * Parses a trust mark delegation.
	 *
	 * @param jwtString The trust mark delegation as a signed JWT string.
	 *                  Must not be {@code null}.
	 *
	 * @return The trust mark delegation.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static TrustMarkDelegation parse(final String jwtString)
		throws ParseException {
		
		try {
			return parse(SignedJWT.parse(jwtString));
		} catch (java.text.ParseException e) {
			throw new ParseException("Invalid trust mark delegation: " + e.getMessage(), e);
		}
	}
}
