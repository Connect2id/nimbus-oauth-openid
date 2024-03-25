/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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


import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.utils.ClaimsSetValidator;
import com.nimbusds.openid.connect.sdk.federation.utils.JWTUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Trust mark claims set.
 *
 * <p>Example claims set:
 *
 * <pre>
 * {
 *   "iss" : "https://swamid.sunet.se",
 *   "sub" : "https://umu.se/op",
 *   "iat" : 1577833200,
 *   "exp" : 1609369200,
 *   "id"  : "https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf"
 * }
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class TrustMarkClaimsSet extends CommonClaimsSet {


	/**
	 * Trust mark claims set verifier.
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
		 * A reusable static instance.
		 */
		public static final TrustMarkClaimsSet.Verifier INSTANCE = new TrustMarkClaimsSet.Verifier();


		/**
		 * Creates a new trust mark claims set verifier.
		 */
		public Verifier() {
			super(null, TrustMarkClaimsSet.getRequiredClaimNames());
		}


		@Override
		public void verify(final JWTClaimsSet claimsSet, final SecurityContext context)
			throws BadJWTException {

			super.verify(claimsSet, context);
			JWTUtils.ensureIssueTimeIsBeforeCurrentTime(claimsSet, getMaxClockSkew());
		}
	}
	
	
	/**
	 * The identifier claim name.
	 */
	public static final String ID_CLAIM_NAME = "id";
	
	
	/**
	 * The mark / logo URI name.
	 */
	public static final String LOGO_URI_CLAIM_NAME = "logo_uri";
	
	
	/**
	 * The expiration time claim name.
	 */
	public static final String EXP_CLAIM_NAME = "exp";
	
	
	/**
	 * The reference claim name.
	 */
	public static final String REF_CLAIM_NAME = "ref";


	/**
	 * The delegation claim name.
	 */
	public static final String DELEGATION_CLAIM_NAME = "delegation";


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
		stdClaimNames.add(ID_CLAIM_NAME);
		stdClaimNames.add(IAT_CLAIM_NAME);
		stdClaimNames.add(LOGO_URI_CLAIM_NAME);
		stdClaimNames.add(EXP_CLAIM_NAME);
		stdClaimNames.add(REF_CLAIM_NAME);
		stdClaimNames.add(DELEGATION_CLAIM_NAME);
		STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

		Set<String> requiredClaimNames = new HashSet<>();
		requiredClaimNames.add(ISS_CLAIM_NAME);
		requiredClaimNames.add(SUB_CLAIM_NAME);
		requiredClaimNames.add(ID_CLAIM_NAME);
		requiredClaimNames.add(IAT_CLAIM_NAME);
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
	 * Creates a new trust mark claims set with the minimum required
	 * claims.
	 *
	 * @param iss  The issuer. Corresponds to the {@code iss} claim. Must
	 *             not be {@code null}.
	 * @param sub  The subject. Corresponds to the {@code sub} claim. Must
	 *             not be {@code null}.
	 * @param id   The identifier. Corresponds to the {@code id} claim.
	 *             Must not be {@code null}.
	 * @param iat  The issue time. Corresponds to the {@code iat} claim.
	 *             Must not be {@code null}.
	 */
	public TrustMarkClaimsSet(final Issuer iss,
				  final Subject sub,
				  final Identifier id,
				  final Date iat) {
		
		setClaim(ISS_CLAIM_NAME, iss.getValue());
		setClaim(SUB_CLAIM_NAME, sub.getValue());
		setClaim(ID_CLAIM_NAME, id.getValue());
		setDateClaim(IAT_CLAIM_NAME, Objects.requireNonNull(iat));
	}
	
	
	/**
	 * Creates a new trust mark claims set from the specified JWT claims
	 * set.
	 *
	 * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
	 *
	 * @throws ParseException If the JWT claims set doesn't represent a
	 * 	                  valid trust mark claims set.
	 */
	public TrustMarkClaimsSet(final JWTClaimsSet jwtClaimsSet)
		throws ParseException {
		
		super(JSONObjectUtils.toJSONObject(jwtClaimsSet));

		validate();
	}


	/**
	 * Validates this claims set.
	 *
	 * @throws ParseException If the claims set is invalid.
	 */
	private void validate()
		throws ParseException {

		ClaimsSetValidator.ensureRequiredClaimsPresence(this, getRequiredClaimNames());
	}
	
	
	/**
	 * Returns the identifier. Corresponds to the {@code id} claim.
	 *
	 * @return The identifier, {@code null} if not specified or parsing
	 *         failed.
	 */
	public Identifier getID() {
		
		return Identifier.parseOptional(getStringClaim(ID_CLAIM_NAME));
	}
	
	
	/**
	 * Gets the mark / logo URI. Corresponds to the {@code logo_uri} claim.
	 *
	 * @return The mark / logo URI, {@code null} if not specified or
	 *         parsing failed.
	 */
	public URI getLogoURI() {
		
		return getURIClaim(LOGO_URI_CLAIM_NAME);
	}
	
	
	/**
	 * Sets the mark / logo URI. Corresponds to the {@code logo_uri} claim.
	 *
	 * @param markURI The mark / logo URI, {@code null} if not specified.
	 */
	public void setLogoURI(final URI markURI) {
		
		setURIClaim(LOGO_URI_CLAIM_NAME, markURI);
	}
	
	
	/**
	 * Gets the expiration time. Corresponds to the {@code exp} claim.
	 *
	 * @return The expiration time, {@code null} if not specified or
	 *         parsing failed.
	 */
	public Date getExpirationTime() {
		
		return getDateClaim(EXP_CLAIM_NAME);
	}
	
	
	/**
	 * Sets the expiration time. Corresponds to the {@code exp} claim.
	 *
	 * @param exp The expiration time, {@code null} if not specified.
	 */
	public void setExpirationTime(final Date exp) {
		
		setDateClaim(EXP_CLAIM_NAME, exp);
	}
	
	
	/**
	 * Gets the reference URI. Corresponds to the {@code ref} claim.
	 *
	 * @return The reference URI, {@code null} if not specified or parsing
	 *         failed.
	 */
	public URI getReference() {
		
		return getURIClaim(REF_CLAIM_NAME);
	}
	
	
	/**
	 * Sets the reference URI. Corresponds to the {@code ref} claim.
	 *
	 * @param refURI The reference URI, {@code null} if not specified.
	 */
	public void setReference(final URI refURI) {
		
		setURIClaim(REF_CLAIM_NAME, refURI);
	}


	/**
	 * Gets the delegation. Corresponds to the {@code delegation} claim.
	 *
	 * @return The delegation, {@code null} if not specified or parsing
	 *         failed.
	 */
	public TrustMarkDelegation getDelegation() {

		String jwtString = getStringClaim(DELEGATION_CLAIM_NAME);
		try {
			SignedJWT signedJWT = SignedJWT.parse(jwtString);
			return TrustMarkDelegation.parse(signedJWT);
		} catch (Exception e) {
			return null;
		}
	}


	/**
	 * Sets the delegation. Corresponds to the {@code delegation} claim.
	 *
	 * @param delegation The delegation, {@code null} if not specified.
	 */
	public void setDelegation(final TrustMarkDelegation delegation) {

		if (delegation != null) {
			setClaim(DELEGATION_CLAIM_NAME, delegation.getSignedJWT().serialize());
		} else {
			setClaim(DELEGATION_CLAIM_NAME, null);
		}
	}


	@Override
	public JWTClaimsSet toJWTClaimsSet()
		throws ParseException {

		validate();

		return super.toJWTClaimsSet();
	}
}
