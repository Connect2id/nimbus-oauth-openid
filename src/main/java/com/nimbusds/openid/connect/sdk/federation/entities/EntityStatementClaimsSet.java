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

package com.nimbusds.openid.connect.sdk.federation.entities;


import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.constraints.TrustChainConstraints;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.StandardOperators;
import com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkID;
import com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkOwner;
import com.nimbusds.openid.connect.sdk.federation.utils.ClaimsSetValidator;
import com.nimbusds.openid.connect.sdk.federation.utils.JWTUtils;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;


/**
 * Entity statement (entity configuration, subordinate statement) claims set.
 *
 * <p>Example claims set:
 *
 * <pre>
 * {
 *   "iss": "https://feide.no",
 *   "sub": "https://ntnu.no",
 *   "iat": 1516239022,
 *   "exp": 1516298022,
 *   "crit": ["jti"],
 *   "jti": "7l2lncFdY6SlhNia",
 *   "source_endpoint": "https://feide.no/federation_api/fetch",
 *   "metadata_policy_crit": ["regexp"],
 *   "metadata": {
 *     "openid_provider": {
 *   	 "issuer": "https://ntnu.no",
 *       "organization_name": "NTNU"
 *     },
 *     "oauth_client": {
 *   	 "organization_name": "NTNU"
 *     }
 *   },
 *     "metadata_policy": {
 *       "openid_provider": {
 *         "id_token_signing_alg_values_supported": {
 *           "subset_of": ["RS256", "RS384", "RS512"]
 *         },
 *         "op_policy_uri": {
 *           "regexp": "^https:\/\/[\\w-]+\\.example\\.com\/[\\w-]+\\.html"
 *         }
 *       },
 * 	 "oauth_client": {
 * 	   "grant_types": {
 * 	     "subset_of": ["authorization_code", "client_credentials"]
 *         },
 *       },
 * 	 "constraints": {
 *         "max_path_length": 2
 *       },
 *   "jwks": {
 *     "keys": [
 *       {
 *         "alg": "RS256",
 *         "kty": "RSA",
 *         "use": "sig",
 *         "key_ops": ["verify"],
 *         "kid": "key1",
 *         "n": "pnXBOusEANuug6ewezb9J_...",
 *         "e": "AQAB"
 *       }
 *     ]
 *   }
 * }
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class EntityStatementClaimsSet extends CommonFederationClaimsSet {


	/**
	 * Entity statement claims set verifier.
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
		 * {@code true} for an entity statement that is an entity
		 * configuration.
		 */
		private final boolean isEntityConfiguration;


		/**
		 * Creates a new entity statement claims set verifier.
		 *
		 * @param isEntityConfiguration {@code true} for an entity
		 *                              configuration, else
		 *                              {@code false}.
		 */
		public Verifier(boolean isEntityConfiguration) {
			super(null, EntityStatementClaimsSet.getRequiredClaimNames());
			this.isEntityConfiguration = isEntityConfiguration;
		}


		@Override
		public void verify(final JWTClaimsSet claimsSet, final SecurityContext context)
			throws BadJWTException {

			super.verify(claimsSet, context);

			if (isEntityConfiguration) {
				if (!claimsSet.getIssuer().equals(claimsSet.getSubject())) {
					throw new BadJWTException("JWT must be self-issued");
				}
			}

			JWTUtils.ensureIssueTimeIsBeforeCurrentTime(claimsSet, getMaxClockSkew());
		}
	}

	
	/**
	 * The JWK set claim name.
	 */
	public static final String JWKS_CLAIM_NAME = "jwks";
	
	
	/**
	 * The authority hints claim name.
	 */
	public static final String AUTHORITY_HINTS_CLAIM_NAME = "authority_hints";
	
	
	/**
	 * The metadata policy claim name.
	 */
	public static final String METADATA_POLICY_CLAIM_NAME = "metadata_policy";


	/**
	 * The constraints claim name.
	 */
	public static final String CONSTRAINTS_CLAIM_NAME = "constraints";


	/**
	 * The critical claim name.
	 */
	public static final String CRIT_CLAIM_NAME = "crit";


	/**
	 * The metadata policy critical claim name.
	 */
	public static final String METADATA_POLICY_CRIT_CLAIM_NAME = "metadata_policy_crit";
	
	
	/**
	 * The trust mark issuers claim name.
	 */
	public static final String TRUST_MARK_ISSUERS_CLAIM_NAME = "trust_mark_issuers";


	/**
	 * The trust mark owners claim name.
	 */
	public static final String TRUST_MARK_OWNERS_CLAIM_NAME = "trust_mark_owners";


	/**
	 * The source endpoint.
	 */
	public static final String SOURCE_ENDPOINT_CLAIM_NAME = "source_endpoint";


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
		stdClaimNames.add(JWKS_CLAIM_NAME);
		stdClaimNames.add(AUTHORITY_HINTS_CLAIM_NAME);
		stdClaimNames.add(METADATA_CLAIM_NAME);
		stdClaimNames.add(METADATA_POLICY_CLAIM_NAME);
		stdClaimNames.add(CONSTRAINTS_CLAIM_NAME);
		stdClaimNames.add(CRIT_CLAIM_NAME);
		stdClaimNames.add(METADATA_POLICY_CRIT_CLAIM_NAME);
		stdClaimNames.add(TRUST_MARKS_CLAIM_NAME);
		stdClaimNames.add(TRUST_MARK_ISSUERS_CLAIM_NAME);
		stdClaimNames.add(TRUST_MARK_OWNERS_CLAIM_NAME);
		stdClaimNames.add(SOURCE_ENDPOINT_CLAIM_NAME);
		STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

		Set<String> requiredClaimNames = new HashSet<>();
		requiredClaimNames.add(ISS_CLAIM_NAME);
		requiredClaimNames.add(SUB_CLAIM_NAME);
		requiredClaimNames.add(IAT_CLAIM_NAME);
		requiredClaimNames.add(EXP_CLAIM_NAME);
		requiredClaimNames.add(JWKS_CLAIM_NAME);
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
	 * Creates a new entity configuration claims set with the minimum
	 * required claims.
	 *
	 * @param entityID The issuer and subject. Must not be {@code null}.
	 * @param iat      The issue time. Must not be {@code null}.
	 * @param exp      The expiration time. Must not be {@code null}.
	 * @param jwks     The entity public JWK set. Must not be {@code null}.
	 */
	public EntityStatementClaimsSet(final EntityID entityID,
					final Date iat,
					final Date exp,
					final JWKSet jwks) {
		this(entityID.toIssuer(), entityID.toSubject(), iat, exp, Objects.requireNonNull(jwks));
	}
	
	
	/**
	 * Creates a new entity statement claims set with the minimum required
	 * claims.
	 *
	 * @param iss  The issuer. Must not be {@code null}.
	 * @param sub  The subject. Must not be {@code null}.
	 * @param iat  The issue time. Must not be {@code null}.
	 * @param exp  The expiration time. Must not be {@code null}.
	 * @param jwks The entity public JWK set, {@code null} if not required.
	 */
	public EntityStatementClaimsSet(final Issuer iss,
					final Subject sub,
					final Date iat,
					final Date exp,
					final JWKSet jwks) {
		
		this(new EntityID(iss.getValue()), new EntityID(sub.getValue()), iat, exp, jwks);
	}
	
	
	/**
	 * Creates a new entity statement claims set with the minimum required
	 * claims.
	 *
	 * @param iss  The issuer. Must not be {@code null}.
	 * @param sub  The subject. Must not be {@code null}.
	 * @param iat  The issue time. Must not be {@code null}.
	 * @param exp  The expiration time. Must not be {@code null}.
	 * @param jwks The entity public JWK set, {@code null} if not required.
	 */
	public EntityStatementClaimsSet(final EntityID iss,
					final EntityID sub,
					final Date iat,
					final Date exp,
					final JWKSet jwks) {

		setIssuer(new Issuer(iss.getValue()));
		setSubject(new Subject(sub.getValue()));
		setDateClaim(IAT_CLAIM_NAME, Objects.requireNonNull(iat, "The iat must not be null"));
		setDateClaim(EXP_CLAIM_NAME, Objects.requireNonNull(exp, "The exp must not be null"));
		
		if (jwks != null) {
			// Prevent leaking of private JWK material
			setClaim(JWKS_CLAIM_NAME, new JSONObject(jwks.toJSONObject(true)));
		}
	}
	
	
	/**
	 * Creates a new entity statement claims set from the specified JWT
	 * claims set.
	 *
	 * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
	 *
	 * @throws ParseException If the JWT claims set doesn't represent a
	 * 	                  valid entity statement claims set.
	 */
	public EntityStatementClaimsSet(final JWTClaimsSet jwtClaimsSet)
		throws ParseException {
		
		super(JSONObjectUtils.toJSONObject(jwtClaimsSet));
		validate();
	}
	
	
	/**
	 * Returns {@code true} if this is an entity configuration.
	 *
	 * @return {@code true} for an entity configuration, else
	 *         {@code false}.
	 */
	public boolean isEntityConfiguration() {
		
		Issuer issuer = getIssuer();
		Subject subject = getSubject();
		
		return issuer != null && subject != null && issuer.getValue().equals(subject.getValue());
	}


	/**
	 * Returns {@code true} if this is a subordinate statement.
	 *
	 * @return {@code true} for a subordinate statement, else
	 *         {@code false}.
	 */
	public boolean isSubordinateStatement() {

		Issuer issuer = getIssuer();
		Subject subject = getSubject();

		return issuer != null && subject != null && ! issuer.getValue().equals(subject.getValue());
	}


	@Override
	public void validate()
		throws ParseException {

		// iss, sub, iat, exp
		super.validate();

		// jwks
		JWKSet jwks = getJWKSet();
		if (jwks == null) {
			throw new ParseException("Missing or invalid jwks");
		}
		if (jwks.isEmpty()) {
			throw new ParseException("The jwks must not be empty");
		}
		if (jwks.containsNonPublicKeys()) {
			throw new ParseException("The jwks must contain public keys only");
		}

		// authority_hints
		if (isSubordinateStatement() && CollectionUtils.isNotEmpty(getAuthorityHints())) {
			throw new ParseException("Subordinate statement must not include " + AUTHORITY_HINTS_CLAIM_NAME);
		}

		// metadata
		if (isEntityConfiguration() && ! hasMetadata()) {
			throw new ParseException("Entity configuration requires metadata");
		}

		// metadata_policy
		if (isEntityConfiguration() && getMetadataPolicyJSONObject() != null) {
			throw new ParseException("Entity configuration must not include " + METADATA_POLICY_CLAIM_NAME);
		}

		// crit
		ClaimsSetValidator.ensureRequiredClaimsPresence(this, getCriticalExtensionClaims());

		// metadata_policy_crit
		if (isEntityConfiguration() && getCriticalMetadataPolicyExtensions() != null) {
			throw new ParseException("Entity configuration must not include " + METADATA_POLICY_CRIT_CLAIM_NAME);
		}

		// trust_mark_issuers
		if (isSubordinateStatement() && getTrustMarkIssuers() != null) {
			throw new ParseException("Subordinate statement must not include " + TRUST_MARK_ISSUERS_CLAIM_NAME);
		}

		// trust_mark owners
		if (isSubordinateStatement() && getTrustMarkOwners() != null) {
			throw new ParseException("Subordinate statement must not include " + TRUST_MARK_OWNERS_CLAIM_NAME);
		}

		// source_endpoint
		if (isEntityConfiguration() && getSourceEndpointURI() != null) {
			throw new ParseException("Entity configuration must not include " + SOURCE_ENDPOINT_CLAIM_NAME);
		}
	}
	
	
	/**
	 * Gets the entity public JWK set. Corresponds to the {@code jwks}
	 * claim.
	 *
	 * @return The entity public JWK set, {@code null} if not specified or
	 *         parsing failed.
	 */
	public JWKSet getJWKSet() {
		
		JSONObject jwkSetJSONObject = getJSONObjectClaim(JWKS_CLAIM_NAME);
		if (jwkSetJSONObject == null) {
			return null;
		}
		try {
			return JWKSet.parse(jwkSetJSONObject);
		} catch (java.text.ParseException e) {
			return null;
		}
	}
	
	
	/**
	 * Gets the entity IDs of the immediate superiors designated as
	 * authority hints. Corresponds to the {@code authority_hints} claim.
	 *
	 * @return The authority hints, {@code null} for a trust anchor or if
	 *         parsing failed.
	 */
	public List<EntityID> getAuthorityHints() {
		
		List<String> strings = getStringListClaim(AUTHORITY_HINTS_CLAIM_NAME);
		
		if (CollectionUtils.isEmpty(strings)) {
			// Empty JSON array [] prohibited
			return null;
		}
		
		List<EntityID> trustChain = new LinkedList<>();
		for (String s: strings) {
			trustChain.add(new EntityID(s));
		}
		return trustChain;
	}
	
	
	/**
	 * Sets the entity IDs of the immediate superiors designated as
	 * authority hints. Corresponds to the {@code authority_hints} claim.
	 *
	 * @param authorityHints The authority hints, {@code null} or empty
	 *                       list for a trust anchor.
	 */
	public void setAuthorityHints(final List<EntityID> authorityHints) {

		// Empty JSON array [] prohibited
		if (CollectionUtils.isNotEmpty(authorityHints)) {
			setClaim(AUTHORITY_HINTS_CLAIM_NAME, Identifier.toStringList(authorityHints));
		} else {
			setClaim(AUTHORITY_HINTS_CLAIM_NAME, null);
		}
	}

	
	/**
	 * Gets the complete metadata policy JSON object. Corresponds to the
	 * {@code metadata_policy} claim.
	 *
	 * @return The metadata policy JSON object, {@code null} if not
	 *         specified or if parsing failed.
	 */
	public JSONObject getMetadataPolicyJSONObject() {
		
		return getJSONObjectClaim(METADATA_POLICY_CLAIM_NAME);
	}
	
	
	/**
	 * Sets the complete metadata policy JSON object. Corresponds to the
	 * {@code metadata_policy} claim.
	 *
	 * @param metadataPolicy The metadata policy JSON object, {@code null}
	 *                       if not specified.
	 */
	public void setMetadataPolicyJSONObject(final JSONObject metadataPolicy) {
	
		setClaim(METADATA_POLICY_CLAIM_NAME, metadataPolicy);
	}
	
	
	/**
	 * Gets the metadata policy for the specified entity type ID.
	 * Corresponds to the {@code metadata_policy} claim.
	 *
	 * @param type The entity type ID. Must not be {@code null}.
	 *
	 * @return The metadata policy, {@code null} or if JSON parsing failed.
	 *
	 * @throws PolicyViolationException On a policy violation.
	 */
	public MetadataPolicy getMetadataPolicy(final EntityType type)
		throws PolicyViolationException {
		
		return getMetadataPolicy(type, StandardOperators.INSTANCE);
	}


	/**
	 * Gets the metadata policy for the specified entity type ID.
	 * Corresponds to the {@code metadata_policy} claim.
	 *
	 * @param type           The entity type ID. Must not be {@code null}.
	 * @param operatorSchema The policy operator schema. Must not be
	 *                       {@code null}.
	 *
	 * @return The metadata policy, {@code null} or if JSON parsing failed.
	 *
	 * @throws PolicyViolationException On a policy violation.
	 */
	public MetadataPolicy getMetadataPolicy(final EntityType type,
						final OperatorSchema operatorSchema)
		throws PolicyViolationException {

		JSONObject o = getMetadataPolicyJSONObject();

		if (o == null) {
			return null;
		}

		try {
			JSONObject policyJSONObject = JSONObjectUtils.getJSONObject(o, type.getValue());
			return MetadataPolicy.parse(policyJSONObject, getCriticalMetadataPolicyExtensions(), operatorSchema);
		} catch (ParseException e) {
			return null;
		}
	}
	
	
	/**
	 * Sets the metadata policy for the specified entity type ID.
	 * Corresponds to the {@code metadata_policy} claim.
	 *
	 * @param type           The entity type ID. Must not be {@code null}.
	 * @param metadataPolicy The metadata policy, {@code null} if not
	 *                       specified.
	 */
	public void setMetadataPolicy(final EntityType type, final MetadataPolicy metadataPolicy) {
		
		JSONObject o = getMetadataPolicyJSONObject();
		
		if (o == null) {
			if (metadataPolicy == null) {
				return; // nothing to clear
			}
			o = new JSONObject();
		}
		
		if (metadataPolicy != null) {
			o.put(type.getValue(), metadataPolicy.toJSONObject());
		} else {
			o.remove(type.getValue());
		}
		
		if (o.isEmpty()) {
			o = null;
		}
		setMetadataPolicyJSONObject(o);
	}
	
	
	/**
	 * Gets the trust chain constraints. Corresponds to the
	 * {@code constraints} claim.
	 *
	 * @return The trust chain constraints, {@code null} if not specified
	 *          or if parsing failed.
	 */
	public TrustChainConstraints getConstraints() {
		
		JSONObject o = getJSONObjectClaim(CONSTRAINTS_CLAIM_NAME);
		
		if (o == null) {
			return null;
		}
		
		try {
			return TrustChainConstraints.parse(o);
		} catch (ParseException e) {
			return null;
		}
	}
	
	
	/**
	 * Sets the trust chain constraints. Corresponds to the
	 * {@code constraints} claim.
	 *
	 * @param constraints The trust chain constraints, {@code null} if not
	 *                    specified.
	 */
	public void setConstraints(final TrustChainConstraints constraints) {
	
		if (constraints != null) {
			setClaim(CONSTRAINTS_CLAIM_NAME, constraints.toJSONObject());
		} else {
			setClaim(CONSTRAINTS_CLAIM_NAME, null);
		}
	}


	/**
	 * Gets the names of the critical extension claims. Corresponds to the
	 * {@code crit} claim.
	 *
	 * @return The names of the critical extension claims, {@code null} if
	 *         none or if parsing failed.
	 */
	public Set<String> getCriticalExtensionClaims() {

		Set<String> stringSet = getStringSetClaim(CRIT_CLAIM_NAME);

		if (CollectionUtils.isEmpty(stringSet)) {
			// Empty JSON array [] prohibited
			return null;
		}

		return stringSet;
	}


	/**
	 * Sets the names of the critical extension claims. Corresponds to the
	 * {@code crit} claim.
	 *
	 * @param claimNames The names of the critical extension claims,
	 *                   {@code null} if not none.
	 */
	public void setCriticalExtensionClaims(final Set<String> claimNames) {

		// Empty JSON array [] prohibited
		if (CollectionUtils.isNotEmpty(claimNames)) {
			setClaim(CRIT_CLAIM_NAME, new LinkedList<>(claimNames));
		} else {
			setClaim(CRIT_CLAIM_NAME, null);
		}
	}


	/**
	 * Gets the names of the critical metadata policy operators.
	 * Corresponds to the {@code metadata_policy_crit} claim.
	 *
	 * @return The names of the critical metadata policy operators,
	 *         {@code null} if none or if parsing failed.
	 */
	public Set<OperatorName> getCriticalMetadataPolicyExtensions() {

		Set<String> stringSet = getStringSetClaim(METADATA_POLICY_CRIT_CLAIM_NAME);

		if (CollectionUtils.isEmpty(stringSet)) {
			// Empty JSON array [] prohibited
			return null;
		}

		Set<OperatorName> operatorNames = new HashSet<>();
		for (String s: stringSet) {
			OperatorName name;
			try {
				name = OperatorName.parse(s);
			} catch (ParseException e) {
				continue; // skip
			}
			operatorNames.add(name);
		}

		return CollectionUtils.isNotEmpty(operatorNames) ? Collections.unmodifiableSet(operatorNames) : null;
	}


	/**
	 * Sets the names of the critical metadata policy operators.
	 * Corresponds to the {@code metadata_policy_crit} claim.
	 *
	 * @param operatorNames The names of the critical metadata policy
	 *                      operators, {@code null} if none.
	 */
	public void setCriticalMetadataPolicyExtensions(final Set<OperatorName> operatorNames) {

		// Empty JSON array [] prohibited
		if (CollectionUtils.isNotEmpty(operatorNames)) {
			List<String> stringList = new LinkedList<>();
			for (OperatorName name : operatorNames) {
				if (name != null) {
					stringList.add(name.getValue());
				}
			}
			setClaim(METADATA_POLICY_CRIT_CLAIM_NAME, stringList);
		} else {
			setClaim(METADATA_POLICY_CRIT_CLAIM_NAME, null);
		}
	}
	
	
	/**
	 * Gets the trust mark issuers. Corresponds to the
	 * {@code trust_mark_issuers} claim.
	 *
	 * @return The trust mark issuers, {@code null} if not specified or
	 *         parsing failed.
	 */
	public Map<TrustMarkID, List<Issuer>> getTrustMarkIssuers() {
		
		JSONObject o = getJSONObjectClaim(TRUST_MARK_ISSUERS_CLAIM_NAME);
		
		if (o == null) {
			return null;
		}
		
		Map<TrustMarkID, List<Issuer>> tmIssuers = new LinkedHashMap<>();
		
		for (String idString: o.keySet()) {
			try {
				List<Issuer> issuerList = new LinkedList<>();
				for (String issuerString: JSONObjectUtils.getStringList(o, idString)) {
					issuerList.add(Issuer.parse(issuerString));
				}
				tmIssuers.put(TrustMarkID.parse(idString), issuerList);
			} catch (ParseException e) {
				// continue
			}
		}
		
		return tmIssuers;
	}
	
	
	/**
	 * Sets the trust marks issuers. Corresponds to the
	 * {@code trust_mark_issuers} claim.
	 *
	 * @param tmIssuers The trust mark issuers, {@code null} if not
	 *                  specified.
	 */
	public void setTrustMarkIssuers(final Map<TrustMarkID, List<Issuer>> tmIssuers) {
		
		if (tmIssuers != null) {
			JSONObject jsonObject = new JSONObject();
			for (Map.Entry<TrustMarkID, List<Issuer>> en: tmIssuers.entrySet()) {
				jsonObject.put(en.getKey().getValue(), Issuer.toStringList(en.getValue()));
			}
			setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, jsonObject);
		} else {
			setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, null);
		}
	}


	/**
	 * Gets the trust mark owners. Corresponds to the
	 * {@code trust_mark_owners} claim.
	 *
	 * @return The trust marks owners, {@code null} if not specified or
	 *         parsing failed.
	 */
	public Map<TrustMarkID, TrustMarkOwner> getTrustMarkOwners() {

		JSONObject o = getJSONObjectClaim(TRUST_MARK_OWNERS_CLAIM_NAME);

		if (o == null) {
			return null;
		}

		Map<TrustMarkID, TrustMarkOwner> tmOwners = new LinkedHashMap<>();

		for (String idString: o.keySet()) {
			try {
				tmOwners.put(TrustMarkID.parse(idString), TrustMarkOwner.parse(JSONObjectUtils.getJSONObject(o, idString)));
			} catch (ParseException e) {
				// continue
			}
		}

		return tmOwners;
	}


	/**
	 * Sets the trust mark owners. Corresponds to the
	 * {@code trust_mark_owners} claim.
	 *
	 * @param tmOwners The trust mark owners, {@code null} if not
	 *                 specified.
	 */
	public void setTrustMarkOwners(final Map<TrustMarkID, TrustMarkOwner> tmOwners) {

		if (tmOwners != null) {
			JSONObject jsonObject = new JSONObject();
			for (Map.Entry<TrustMarkID, TrustMarkOwner> en: tmOwners.entrySet()) {
				jsonObject.put(en.getKey().getValue(), en.getValue().toJSONObject());
			}
			setClaim(TRUST_MARK_OWNERS_CLAIM_NAME, jsonObject);
		} else {
			setClaim(TRUST_MARK_OWNERS_CLAIM_NAME, null);
		}
	}


	/**
	 * Gets the source endpoint. Corresponds to the {@code source_endpoint}
	 * claim.
	 *
	 * @return The source endpoint, {@code null} if not specified or
	 *         parsing failed.
	 */
	public URI getSourceEndpointURI() {

		return getURIClaim(SOURCE_ENDPOINT_CLAIM_NAME);
	}


	/**
	 * Sets the source endpoint. Corresponds to the {@code source_endpoint}
	 * claim.
	 *
	 * @param sourceURI The source endpoint, {@code null} if not specified.
	 */
	public void setSourceEndpointURI(final URI sourceURI) {

		setURIClaim(SOURCE_ENDPOINT_CLAIM_NAME, sourceURI);
	}
}
