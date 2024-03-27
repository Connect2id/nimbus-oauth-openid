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

package com.nimbusds.openid.connect.sdk.federation.registration;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.CommonFederationStatement;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityStatementClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Explicit client registration statement.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public final class ExplicitClientRegistration extends CommonFederationStatement {


	/**
	 * Creates a new explicit client registration statement.
	 *
	 * @param jwt       The explicit client registration statement as
	 *                  signed JWT. Must not be {@code null}.
	 * @param claimsSet The explicit client registration claims set. Must
	 *                  not be {@code null}.
	 */
	private ExplicitClientRegistration(final SignedJWT jwt,
                                           final ExplicitClientRegistrationClaimsSet claimsSet) {
		super(JWTUtils.requireSigned(jwt), Objects.requireNonNull(claimsSet));
	}


	@Override
	public EntityStatementClaimsSet getClaimsSet() {
		return (EntityStatementClaimsSet) super.getClaimsSet();
	}


	@Override
	public Base64URL verifySignature(JWKSet jwkSet)
		throws BadJOSEException, JOSEException {

		return JWTUtils.verifySignature(
			getSignedJWT(),
			JOSE_OBJECT_TYPE,
			new ExplicitClientRegistrationClaimsSet.Verifier(),
			jwkSet);
	}


	/**
	 * Signs the specified explicit client registration claims set.
	 *
	 * @param claimsSet  The explicit client registration claims set. Must
	 *                   not be {@code null}.
	 * @param signingJWK The private signing JWK. Must be contained in the
	 *                   entity JWK set and not {@code null}.
	 *
	 * @return The signed explicit client registration statement.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static ExplicitClientRegistration sign(final ExplicitClientRegistrationClaimsSet claimsSet,
                                                      final JWK signingJWK)
		throws JOSEException {
		
		return sign(claimsSet, signingJWK, JWTUtils.resolveSigningAlgorithm(signingJWK));
	}
	
	
	/**
	 * Signs the specified explicit client registration claims set.
	 *
	 * @param claimsSet  The explicit client registration claims set. Must
	 *                   not be {@code null}.
	 * @param signingJWK The private signing JWK. Must be contained in the
	 *                   entity JWK set and not {@code null}.
	 * @param jwsAlg     The signing algorithm. Must be supported by the
	 *                   JWK and not {@code null}.
	 *
	 * @return The signed explicit client registration statement.
	 *
	 * @throws JOSEException On an internal signing exception.
	 */
	public static ExplicitClientRegistration sign(final ExplicitClientRegistrationClaimsSet claimsSet,
                                                      final JWK signingJWK,
                                                      final JWSAlgorithm jwsAlg)
		throws JOSEException {
		
		try {
			return new ExplicitClientRegistration(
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
	 * Parses an explicit client registration statement.
	 *
	 * @param jwt The explicit client registration statement as a signed
	 *            JWT. Must not be {@code null}.
	 *
	 * @return The explicit client registration statement.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static ExplicitClientRegistration parse(final SignedJWT jwt)
		throws ParseException {
		
		return new ExplicitClientRegistration(jwt, new ExplicitClientRegistrationClaimsSet(JWTUtils.parseSignedJWTClaimsSet(jwt)));
	}
	
	
	/**
	 * Parses an explicit client registration statement.
	 *
	 * @param jwtString The explicit client registration statement as a
	 *                  signed JWT string. Must not be {@code null}.
	 *
	 * @return The explicit client registration statement.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static ExplicitClientRegistration parse(final String jwtString)
		throws ParseException {
		
		try {
			return parse(SignedJWT.parse(jwtString));
		} catch (java.text.ParseException e) {
			throw new ParseException("Invalid explicit client registration statement: " + e.getMessage(), e);
		}
	}
}
