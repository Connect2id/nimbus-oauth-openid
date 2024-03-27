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
 * Trust mark.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public final class TrustMark {


	/**
	 * The trust mark JOSE object type
	 * ({@code trust-mark+jwt}).
	 */
	public static final JOSEObjectType JOSE_OBJECT_TYPE = new JOSEObjectType("trust-mark+jwt");


	/**
	 * The trust mark content type
	 * ({@code application/trust-mark+jwt}).
	 */
	public static final ContentType CONTENT_TYPE = new ContentType("application", JOSE_OBJECT_TYPE.getType());


	/**
	 * The trust mark as signed JWT.
	 */
	private final SignedJWT jwt;


	/**
	 * The trust mark claims set.
	 */
	private final TrustMarkClaimsSet claimsSet;


	/**
	 * Creates a new trust mark.
	 *
	 * @param jwt       The trust mark as signed JWT. Must not be
	 *                  {@code null}.
	 * @param claimsSet The trust mark claims set. Must not be
	 *                  {@code null}.
	 */
	private TrustMark(final SignedJWT jwt,
                          final TrustMarkClaimsSet claimsSet) {
		
		this.jwt = JWTUtils.requireSigned(jwt);
		this.claimsSet = Objects.requireNonNull(claimsSet);
	}


	/**
	 * Returns the ID. Corresponds to the {@code id} claim.
	 *
	 * @return The ID.
	 */
	public TrustMarkID getID() {
		return getClaimsSet().getID();
	}
	
	
	/**
	 * Returns the signed JWT.
	 *
	 * @return The trust mark as signed JWT.
	 */
	public SignedJWT getSignedJWT() {
		return jwt;
	}
	
	
	/**
	 * Returns the trust mark claims set.
	 *
	 * @return The trust mark claims set.
	 */
	public TrustMarkClaimsSet getClaimsSet() {
		return claimsSet;
	}


	/**
	 * Returns a trust mark entry for this trust mark.
	 *
	 * @return The trust mark entry.
	 */
	public TrustMarkEntry toEntry() {
		return new TrustMarkEntry(this);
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
			TrustMarkClaimsSet.Verifier.INSTANCE,
			jwkSet);
	}
	
	
	/**
	 * Signs the specified trust mark claims set.
	 *
	 * @param claimsSet  The trust mark claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must contain a key ID and
	 *                   not be {@code null}.
	 *
	 * @return The signed trust mark.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static TrustMark sign(final TrustMarkClaimsSet claimsSet,
                                     final JWK signingJWK)
		throws JOSEException {
		
		return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
	}
	
	
	/**
	 * Signs the specified trust mark claims set.
	 *
	 * @param claimsSet  The trust mark claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must contain a key ID and
	 *                   not be {@code null}.
	 * @param jwsAlg     The signing algorithm. Must be supported by the
	 *                   JWK and not {@code null}.
	 *
	 * @return The signed trust mark.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static TrustMark sign(final TrustMarkClaimsSet claimsSet,
                                     final JWK signingJWK,
                                     final JWSAlgorithm jwsAlg)
		throws JOSEException {
		
		try {
			return new TrustMark(
				JWTUtils.sign(
					signingJWK,
					true,
					jwsAlg,
					JOSE_OBJECT_TYPE,
					claimsSet.toJWTClaimsSet()),
				claimsSet);
		} catch (ParseException e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}
	
	
	/**
	 * Parses a trust mark.
	 *
	 * @param jwt The trust mark as a signed JWT. Must not be {@code null}.
	 *
	 * @return The trust mark.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static TrustMark parse(final SignedJWT jwt)
		throws ParseException {
		
		return new TrustMark(jwt, new TrustMarkClaimsSet(JWTUtils.parseSignedJWTClaimsSet(jwt)));
	}
	
	
	/**
	 * Parses a trust mark.
	 *
	 * @param jwtString The trust mark as a signed JWT string. Must not be
	 *                  {@code null}.
	 *
	 * @return The trust mark.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static TrustMark parse(final String jwtString)
		throws ParseException {
		
		try {
			return parse(SignedJWT.parse(jwtString));
		} catch (java.text.ParseException e) {
			throw new ParseException("Invalid trust mark: " + e.getMessage(), e);
		}
	}
}
