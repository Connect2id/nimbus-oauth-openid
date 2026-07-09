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

package com.nimbusds.openid.federation.sdk.trust;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationJWT;
import com.nimbusds.openid.federation.sdk.utils.JWTUtils;

import java.util.Objects;


/**
 * Federation JWT verifier.
 *
 * <p>Verifies OpenID Federation JWT signatures while enforcing a configured
 * list of permitted JWS algorithms.
 */
public final class FederationJWTVerifier {


	/**
	 * Verifies the signature of the specified federation JWT, enforcing the
	 * permitted JWS algorithms from the specified settings.
	 *
	 * @param jwt            The federation JWT. Must not be {@code null}.
	 * @param jwkSet         The JWK set for the signature verification. Must
	 *                       not be {@code null}.
	 * @param verifySettings The federation JWT verify settings. Must not be
	 *                       {@code null}.
	 *
	 * @return The SHA-256 thumbprint of the key used to successfully verify
	 *         the signature.
	 *
	 * @throws BadJOSEException If the signature is invalid or the JWS
	 *                          algorithm is not permitted.
	 * @throws JOSEException    If an internal JOSE exception occurred.
	 */
	public static Base64URL verifySignature(final OpenIDFederationJWT jwt,
	                                          final JWKSet jwkSet,
	                                          final FederationJWTVerifySettings verifySettings)
		throws BadJOSEException, JOSEException {

		Objects.requireNonNull(jwt);
		return verifySignature(jwt.getSignedJWT(), jwkSet, verifySettings);
	}


	private static Base64URL verifySignature(final SignedJWT jwt,
	                                         final JWKSet jwkSet,
	                                         final FederationJWTVerifySettings verifySettings)
		throws BadJOSEException, JOSEException {

		Objects.requireNonNull(jwt);
		Objects.requireNonNull(jwkSet);
		Objects.requireNonNull(verifySettings);

		JWSAlgorithm headerAlg = jwt.getHeader().getAlgorithm();
		if (!verifySettings.isJWSAlgorithmPermitted(headerAlg)) {
			throw new BadJOSEException("JWT rejected: JWS algorithm not permitted: " + headerAlg);
		}

		return JWTUtils.verifySignature(jwt, jwkSet);
	}


	private FederationJWTVerifier() {}
}
