/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2021, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.api;


import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.CommonFederationClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.trust.TrustChain;
import com.nimbusds.openid.connect.sdk.federation.utils.JWTUtils;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Resolve statement claims set.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class ResolveStatementClaimsSet extends CommonFederationClaimsSet {


	/**
	 * Resolve statement claims set verifier.
	 *
	 * <p>Verifies:
	 *
	 * <ul>
	 *     <li>The presence of the required claims.
	 *     <li>The current time is within the "iat" and "exp" window.
	 * </ul>
	 */
	@Immutable
	public static class Verifier extends DefaultJWTClaimsVerifier {


		/**
		 * Creates a new resolve statement claims set verifier.
		 */
		public Verifier() {
			super(null, ResolveStatementClaimsSet.getRequiredClaimNames());
		}


		@Override
		public void verify(final JWTClaimsSet claimsSet, final SecurityContext context)
			throws BadJWTException {

			super.verify(claimsSet, context);

			JWTUtils.ensureIssueTimeIsBeforeCurrentTime(claimsSet, getMaxClockSkew());
		}
	}
	
	
	/**
	 * The trust chain claim name.
	 */
	public static final String TRUST_CHAIN_CLAIM_NAME = "trust_chain";
	
	
	/**
	 * The names of the standard top-level claims.
	 */
	private static final Set<String> STD_CLAIM_NAMES;


	/**
	 * The names of the required top-level claims.
	 */
	private static final Set<String> REQUIRED_CLAIM_NAMES;
	
	static {
		Set<String> stdClaimNames = new HashSet<>();
		stdClaimNames.add(ISS_CLAIM_NAME);
		stdClaimNames.add(SUB_CLAIM_NAME);
		stdClaimNames.add(IAT_CLAIM_NAME);
		stdClaimNames.add(EXP_CLAIM_NAME);
		stdClaimNames.add(METADATA_CLAIM_NAME);
		stdClaimNames.add(TRUST_MARKS_CLAIM_NAME);
		stdClaimNames.add(TRUST_CHAIN_CLAIM_NAME);
		STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

		Set<String> requiredClaimNames = new HashSet<>();
		requiredClaimNames.add(ISS_CLAIM_NAME);
		requiredClaimNames.add(SUB_CLAIM_NAME);
		requiredClaimNames.add(IAT_CLAIM_NAME);
		requiredClaimNames.add(EXP_CLAIM_NAME);
		requiredClaimNames.add(METADATA_CLAIM_NAME);
		REQUIRED_CLAIM_NAMES = Collections.unmodifiableSet(requiredClaimNames);
	}
	
	
	/**
	 * Gets the names of the standard top-level claims.
	 *
	 * @return The names of the standard top-level claims (read-only set).
	 */
	public static Set<String> getStandardClaimNames() {
		
		return STD_CLAIM_NAMES;
	}


	/**
	 * Gets the names of the required top-level claims.
	 *
	 * @return The names of the required top-level claims (read-only set).
	 */
	public static Set<String> getRequiredClaimNames() {

		return REQUIRED_CLAIM_NAMES;
	}
	
	
	/**
	 * Creates a new resolve statement claims set with the minimum required
	 * claims.
	 *
	 * @param iss      The issuer. Must not be {@code null}.
	 * @param sub      The subject. Must not be {@code null}.
	 * @param iat      The issue time. Must not be {@code null}.
	 * @param exp      The expiration time. Must not be {@code null}.
	 * @param metadata The entity metadata. Must not be {@code null}.
	 */
	public ResolveStatementClaimsSet(final Issuer iss,
					 final Subject sub,
					 final Date iat,
					 final Date exp,
					 final Map<EntityType, JSONObject> metadata) {
		
		this(new EntityID(iss.getValue()), new EntityID(sub.getValue()), iat, exp, metadata);
	}
	
	
	/**
	 * Creates a new resolve statement claims set with the minimum required
	 * claims.
	 *
	 * @param iss      The issuer. Must not be {@code null}.
	 * @param sub      The subject. Must not be {@code null}.
	 * @param iat      The issue time. Must not be {@code null}.
	 * @param exp      The expiration time. Must not be {@code null}.
	 * @param metadata The entity metadata. Must not be {@code null}.
	 */
	public ResolveStatementClaimsSet(final EntityID iss,
					 final EntityID sub,
					 final Date iat,
					 final Date exp,
					 final Map<EntityType, JSONObject> metadata) {
		
		setClaim(ISS_CLAIM_NAME, iss.getValue());
		setClaim(SUB_CLAIM_NAME, sub.getValue());
		setDateClaim(IAT_CLAIM_NAME, Objects.requireNonNull(iat, "The iat must not be null"));
		setDateClaim(EXP_CLAIM_NAME, Objects.requireNonNull(exp, "The exp must not be null"));

		JSONObject metadataClaim = new JSONObject();
		for (Map.Entry<EntityType, JSONObject> en: metadata.entrySet()) {
			if (en.getValue() != null) {
				metadataClaim.put(en.getKey().getValue(), en.getValue());
			}
		}

		setClaim(METADATA_CLAIM_NAME, metadataClaim);
	}
	
	
	/**
	 * Creates a new resolve statement claims set from the specified JWT
	 * claims set.
	 *
	 * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
	 *
	 * @throws ParseException If the JWT claims set doesn't represent a
	 * 	                  valid resolve statement claims set.
	 */
	public ResolveStatementClaimsSet(final JWTClaimsSet jwtClaimsSet)
		throws ParseException {
		
		super(JSONObjectUtils.toJSONObject(jwtClaimsSet));
		validate();
	}


	@Override
	protected void validate() throws ParseException {

		// iss, sub, iat, exp
		super.validate();

		if (! hasMetadata()) {
			throw new ParseException("Resolve statement requires metadata");
		}
	}


	/**
	 * Gets the trust chain. Corresponds to the {@code trust_chain} claim.
	 *
	 * @return The trust chain, {@code null} if not specified or parsing
	 *         failed.
	 */
	public TrustChain getTrustChain() {
		
		List<String> chainJWTs = getStringListClaim(TRUST_CHAIN_CLAIM_NAME);
		
		if (CollectionUtils.isEmpty(chainJWTs)) {
			return null;
		}
		
		try {
			return TrustChain.parseSerialized(chainJWTs);
		} catch (ParseException e) {
			return null;
		}
	}
	
	
	/**
	 * Sets the trust chain. Corresponds to the {@code trust_chain} claim.
	 *
	 * @param trustChain The trust chain, {@code null} if not specified.
	 */
	public void setTrustChain(final TrustChain trustChain) {
		
		if (trustChain != null) {
			setClaim(TRUST_CHAIN_CLAIM_NAME, trustChain.toSerializedJWTs());
		} else {
			setClaim(TRUST_CHAIN_CLAIM_NAME, null);
		}
	}
}
