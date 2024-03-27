/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2020, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.entities;


import com.nimbusds.jose.JOSEException;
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
 * Entity statement, which can be an entity configuration or a subordinate
 * statement.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public final class EntityStatement extends CommonFederationStatement {
	
	
	/**
	 * Creates a new entity statement.
	 *
	 * @param jwt       The entity statement as signed JWT. Must not be
	 *                  {@code null}.
	 * @param claimsSet The entity statement claims set. Must not be
	 *                  {@code null}.
	 */
	private EntityStatement(final SignedJWT jwt,
				final EntityStatementClaimsSet claimsSet) {
		super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
	}


	@Override
	public EntityStatementClaimsSet getClaimsSet() {
		return (EntityStatementClaimsSet) super.getClaimsSet();
	}


	/**
	 * Verifies the JWT signature for an entity configuration and checks
	 * its type, issue and expiration times.
	 *
	 * @return The SHA-256 thumbprint of the key used to successfully
	 *         verify the signature.
	 *
	 * @throws BadJOSEException If the signature is invalid or the JWT
	 *                          claims verification failed.
	 * @throws JOSEException    On an internal JOSE exception.
	 */
	public Base64URL verifySignatureOfEntityConfiguration()
		throws BadJOSEException, JOSEException {
		
		if (! getClaimsSet().isEntityConfiguration()) {
			throw new BadJOSEException("Entity statement not self-issued");
		}
		
		return verifySignature(getClaimsSet().getJWKSet());
	}
	
	
	/**
	 * Verifies the JWT signature and checks the entity statement type,
	 * issue and expiration times.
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
			getSignedJWT(),
			JOSE_OBJECT_TYPE,
			new EntityStatementClaimsSet.Verifier(getClaimsSet().isEntityConfiguration()),
			jwkSet);
	}
	
	
	/**
	 * Signs the specified entity statement claims set.
	 *
	 * @param claimsSet  The entity statement claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must contain a key ID.
	 *                   For an entity configuration the JWK must be
	 *                   contained in the entity JWK set. Must not be
	 *                   {@code null}.
	 *
	 * @return The signed entity statement.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static EntityStatement sign(final EntityStatementClaimsSet claimsSet,
					   final JWK signingJWK)
		throws JOSEException {
		
		return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
	}
	
	
	/**
	 * Signs the specified entity statement claims set.
	 *
	 * @param claimsSet  The entity statement claims set. Must not be
	 *                   {@code null}.
	 * @param signingJWK The private signing JWK. Must contain a key ID.
	 *                   For an entity configuration the JWK must be
	 *                   contained in the entity JWK set. Must not be
	 *                   {@code null}.
	 * @param jwsAlg     The signing algorithm. Must be supported by the
	 *                   JWK and not {@code null}.
	 *
	 * @return The signed entity statement.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static EntityStatement sign(final EntityStatementClaimsSet claimsSet,
					   final JWK signingJWK,
					   final JWSAlgorithm jwsAlg)
		throws JOSEException {
		
		if (claimsSet.isEntityConfiguration() && ! claimsSet.getJWKSet().containsJWK(signingJWK)) {
			throw new JOSEException("Signing JWK not found in JWK set of entity configuration");
		}
		
		try {
			return new EntityStatement(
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
	 * Parses an entity statement.
	 *
	 * @param jwt The entity statement as a signed JWT. Must not be
	 *            {@code null}.
	 *
	 * @return The entity statement.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static EntityStatement parse(final SignedJWT jwt)
		throws ParseException {
		
		return new EntityStatement(jwt, new EntityStatementClaimsSet(JWTUtils.parseSignedJWTClaimsSet(jwt)));
	}
	
	
	/**
	 * Parses an entity statement.
	 *
	 * @param jwtString The entity statement as a signed JWT string. Must
	 *                  not be {@code null}.
	 *
	 * @return The entity statement.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static EntityStatement parse(final String jwtString)
		throws ParseException {
		
		try {
			return parse(SignedJWT.parse(jwtString));
		} catch (java.text.ParseException e) {
			throw new ParseException("Invalid entity statement: " + e.getMessage(), e);
		}
	}
}
