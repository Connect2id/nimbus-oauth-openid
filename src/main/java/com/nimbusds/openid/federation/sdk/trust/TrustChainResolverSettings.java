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


import net.jcip.annotations.Immutable;

import java.util.Objects;


/**
 * Trust chain resolver settings.
 *
 * <p>Aggregates trust chain retriever settings and federation JWT signature
 * verification settings for use with {@link TrustChainResolver}.
 */
@Immutable
public final class TrustChainResolverSettings {


	/**
	 * The default trust chain resolver settings.
	 */
	public static final TrustChainResolverSettings DEFAULT = new Builder().build();


	/**
	 * The trust chain retriever settings.
	 */
	private final TrustChainRetrieverSettings retrieverSettings;


	/**
	 * The federation JWT verify settings.
	 */
	private final FederationJWTVerifySettings verifySettings;


	/**
	 * Creates new trust chain resolver settings.
	 *
	 * @param retrieverSettings The trust chain retriever settings. Must not be
	 *                          {@code null}.
	 * @param verifySettings  The federation JWT verify settings. Must not be
	 *                        {@code null}.
	 */
	private TrustChainResolverSettings(final TrustChainRetrieverSettings retrieverSettings,
	                                   final FederationJWTVerifySettings verifySettings) {

		this.retrieverSettings = Objects.requireNonNull(retrieverSettings);
		this.verifySettings = Objects.requireNonNull(verifySettings);
	}


	/**
	 * Returns the trust chain retriever settings.
	 *
	 * @return The trust chain retriever settings.
	 */
	public TrustChainRetrieverSettings getRetrieverSettings() {

		return retrieverSettings;
	}


	/**
	 * Returns the federation JWT verify settings.
	 *
	 * @return The federation JWT verify settings.
	 */
	public FederationJWTVerifySettings getVerifySettings() {

		return verifySettings;
	}


	/**
	 * Builder for constructing trust chain resolver settings.
	 */
	public static class Builder {


		/**
		 * The trust chain retriever settings.
		 */
		private TrustChainRetrieverSettings retrieverSettings = TrustChainRetrieverSettings.DEFAULT;


		/**
		 * The federation JWT verify settings.
		 */
		private FederationJWTVerifySettings verifySettings = FederationJWTVerifySettings.DEFAULT;


		/**
		 * Creates a new trust chain resolver settings builder with default
		 * values.
		 */
		public Builder() {
		}


		/**
		 * Creates a new trust chain resolver settings builder from the
		 * specified settings.
		 *
		 * @param settings The trust chain resolver settings. Must not be
		 *                 {@code null}.
		 */
		public Builder(final TrustChainResolverSettings settings) {

			Objects.requireNonNull(settings);
			this.retrieverSettings = settings.retrieverSettings;
			this.verifySettings = settings.verifySettings;
		}


		/**
		 * Sets the trust chain retriever settings.
		 *
		 * @param retrieverSettings The trust chain retriever settings. Must not be
		 *                          {@code null}.
		 *
		 * @return This builder.
		 */
		public Builder retrieverSettings(final TrustChainRetrieverSettings retrieverSettings) {

			this.retrieverSettings = Objects.requireNonNull(retrieverSettings);
			return this;
		}


		/**
		 * Sets the federation JWT verify settings.
		 *
		 * @param verifySettings The federation JWT verify settings. Must not be
		 *                       {@code null}.
		 *
		 * @return This builder.
		 */
		public Builder verifySettings(final FederationJWTVerifySettings verifySettings) {

			this.verifySettings = Objects.requireNonNull(verifySettings);
			return this;
		}


		/**
		 * Builds new trust chain resolver settings.
		 *
		 * @return The trust chain resolver settings.
		 */
		public TrustChainResolverSettings build() {

			return new TrustChainResolverSettings(retrieverSettings, verifySettings);
		}
	}
}
