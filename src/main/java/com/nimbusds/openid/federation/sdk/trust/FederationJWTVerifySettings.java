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


import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JOSEUtils;
import net.jcip.annotations.Immutable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;


/**
 * Federation JWT verify settings.
 *
 * <p>Specifies the JWS algorithms permitted for verifying OpenID Federation
 * JWTs such as entity configurations and subordinate statements.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0
 * </ul>
 */
@Immutable
public final class FederationJWTVerifySettings {


	/**
	 * The default JWS algorithm (OpenID Federation 1.0).
	 */
	public static final JWSAlgorithm DEFAULT_JWS_ALG = JWSAlgorithm.RS256;


	/**
	 * The default federation JWT verify settings (RS256 only).
	 */
	public static final FederationJWTVerifySettings DEFAULT = new Builder().build();


	/**
	 * The permitted JWS algorithms.
	 */
	private final List<JWSAlgorithm> permittedJWSAlgorithms;


	/**
	 * Creates new federation JWT verify settings.
	 *
	 * @param permittedJWSAlgorithms The permitted JWS algorithms. Must not
	 *                                 be empty or contain {@code null} items.
	 */
	private FederationJWTVerifySettings(final List<JWSAlgorithm> permittedJWSAlgorithms) {

		if (CollectionUtils.isEmpty(permittedJWSAlgorithms)) {
			throw new IllegalArgumentException("The permitted JWS algorithms must not be empty");
		}

		CollectionUtils.ensureNonNullItems(permittedJWSAlgorithms);
		JOSEUtils.ensureNoNoneJWSAlg(permittedJWSAlgorithms);

		Set<JWSAlgorithm> uniqueAlgs = new HashSet<>();
		for (JWSAlgorithm alg : permittedJWSAlgorithms) {
			if (!uniqueAlgs.add(alg)) {
				throw new IllegalArgumentException("Duplicate JWS algorithm: " + alg);
			}
		}

		this.permittedJWSAlgorithms = Collections.unmodifiableList(new ArrayList<>(permittedJWSAlgorithms));
	}


	boolean isJWSAlgorithmPermitted(final JWSAlgorithm jwsAlgorithm) {

		return permittedJWSAlgorithms.contains(jwsAlgorithm);
	}


	/**
	 * Builder for constructing federation JWT verify settings.
	 */
	public static class Builder {


		/**
		 * The permitted JWS algorithms, {@code null} until configured.
		 */
		private List<JWSAlgorithm> permittedJWSAlgorithms;


		/**
		 * Creates a new federation JWT verify settings builder with default
		 * values.
		 */
		public Builder() {
		}


		/**
		 * Creates a new federation JWT verify settings builder from the
		 * specified settings.
		 *
		 * @param settings The federation JWT verify settings. Must not be
		 *                 {@code null}.
		 */
		public Builder(final FederationJWTVerifySettings settings) {

			Objects.requireNonNull(settings);
			this.permittedJWSAlgorithms = new ArrayList<>(settings.permittedJWSAlgorithms);
		}


		/**
		 * Sets or adds the permitted JWS algorithms. If none are configured
		 * yet the specified algorithms are set; otherwise they are appended.
		 * No-op if {@code null} or empty.
		 *
		 * @param permittedJWSAlgorithms The permitted JWS algorithms. Must
		 *                               not contain {@code null} items.
		 *
		 * @return This builder.
		 */
		public Builder permittedJWSAlgorithms(final List<JWSAlgorithm> permittedJWSAlgorithms) {

			if (CollectionUtils.isEmpty(permittedJWSAlgorithms)) {
				return this;
			}

			if (CollectionUtils.isEmpty(this.permittedJWSAlgorithms)) {
				this.permittedJWSAlgorithms = new ArrayList<>(permittedJWSAlgorithms);
			} else {
				this.permittedJWSAlgorithms.addAll(permittedJWSAlgorithms);
			}
			return this;
		}


		/**
		 * Adds a permitted JWS algorithm.
		 *
		 * @param permittedJWSAlgorithm The permitted JWS algorithm. Must not
		 *                              be {@code null}.
		 *
		 * @return This builder.
		 */
		public Builder permittedJWSAlgorithm(final JWSAlgorithm permittedJWSAlgorithm) {

			return permittedJWSAlgorithms(Collections.singletonList(permittedJWSAlgorithm));
		}


		/**
		 * Builds new federation JWT verify settings.
		 *
		 * @return The federation JWT verify settings.
		 */
		public FederationJWTVerifySettings build() {

			try {
				List<JWSAlgorithm> algs = CollectionUtils.isEmpty(permittedJWSAlgorithms)
					? Collections.singletonList(DEFAULT_JWS_ALG)
					: permittedJWSAlgorithms;
				return new FederationJWTVerifySettings(algs);
			} catch (IllegalArgumentException e) {
				throw new IllegalStateException(e.getMessage(), e);
			}
		}
	}
}
