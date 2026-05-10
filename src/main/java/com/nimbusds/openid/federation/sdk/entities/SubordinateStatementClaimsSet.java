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

package com.nimbusds.openid.federation.sdk.entities;


import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.StandardOperators;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.*;


/**
 * Subordinate statement claims set.
 *
 * <p>Standard claims:
 *
 * <ul>
 *      <li>iss (required)
 *      <li>sub (required)
 *      <li>iat (required)
 *      <li>exp (required)
 *      <li>jwks (required)
 *      <li>constraints (optional)
 *      <li>metadata_policy (optional)
 *      <li>metadata_policy_crit (optional)
 *      <li>source_endpoint (optional)
 * </ul>
 *
 * <p>Example subordinate statement claims set:
 *
 * <pre>
 * {
 *   "iss": "https://feide.no",
 *   "sub": "https://ntnu.no",
 *   "iat": 1516239022,
 *   "exp": 1516843822,
 *   "jwks": {
 *     "keys": [
 *       {
 *         "kty": "RSA",
 *         "alg": "RS256",
 *         "use": "sig",
 *         "kid": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
 *         "n": "vHOJrp-zLST7FwvzAwelR9Vo...",
 *         "e": "AQAB"
 *       }
 *     ]
 *   },
 *   "metadata": {
 *     "openid_provider": {
 *       "issuer": "https://ntnu.no",
 *       "organization_name": "NTNU"
 *     },
 *     "oauth_client": {
 *       "organization_name": "NTNU"
 *     }
 *   },
 *   "metadata_policy": {
 *     "openid_provider": {
 *       "id_token_signing_alg_values_supported": {
 *         "subset_of": [ "RS256", "RS384", "RS512" ]
 *       },
 *       "op_policy_uri": {
 *         "regexp": "^https://[\\w-]+\\.example\\.com/[\\w-]+\\.html"
 *       }
 *     },
 *     "oauth_client": {
 *       "grant_types": {
 *         "one_of": [ "authorization_code", "client_credentials" ]
 *       }
 *     }
 *   },
 *   "constraints": {
 *     "max_path_length": 2
 *   },
 *   "crit": [
 *     "jti"
 *   ],
 *   "metadata_policy_crit": [
 *     "regexp"
 *   ],
 *   "source_endpoint": "https://feide.no/federation_api/fetch",
 *   "jti": "7l2lncFdY6SlhNia"
 * }
 * </pre>
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 3.1.3.
 * </ul>
 */
public class SubordinateStatementClaimsSet extends EntityStatementClaimsSet {


        /**
         * The constraints claim name.
         */
        public static final String CONSTRAINTS_CLAIM_NAME = "constraints";


        /**
         * The metadata policy claim name.
         */
        public static final String METADATA_POLICY_CLAIM_NAME = "metadata_policy";


        /**
         * The metadata policy critical claim name.
         */
        public static final String METADATA_POLICY_CRIT_CLAIM_NAME = "metadata_policy_crit";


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
                Set<String> stdClaimNames = new HashSet<>(EntityWithMetadataClaimsSet.getStandardClaimNames());
                stdClaimNames.add(CONSTRAINTS_CLAIM_NAME);
                stdClaimNames.add(METADATA_POLICY_CLAIM_NAME);
                stdClaimNames.add(METADATA_POLICY_CRIT_CLAIM_NAME);
                stdClaimNames.add(SOURCE_ENDPOINT_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                Set<String> requiredClaimNames = new HashSet<>(EntityStatementClaimsSet.getRequiredClaimNames());
                requiredClaimNames.add(JWKS_CLAIM_NAME);
                REQUIRED_CLAIM_NAMES = Collections.unmodifiableSet(requiredClaimNames);
        }


        /**
         * Gets the names of the standard top-level claims.
         *
         * @return The names of the standard top-level claims.
         */
        public static Set<String> getStandardClaimNames() {

                return STD_CLAIM_NAMES;
        }


        /**
         * Gets the names of the required top-level claims.
         *
         * @return The names of the required top-level claims.
         */
        public static Set<String> getRequiredClaimNames() {

                return REQUIRED_CLAIM_NAMES;
        }


        /**
         * Creates a new subordinate statement claims set with the minimum
         * required claims.
         *
         * @param iss  The issuer. Must not be {@code null}.
         * @param sub  The subject. Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param exp  The expiration time. Must not be {@code null}.
         * @param jwks The entity public JWK set. Must not be {@code null}.
         */
        public SubordinateStatementClaimsSet(final EntityID iss,
                                             final EntityID sub,
                                             final Date iat,
                                             final Date exp,
                                             final JWKSet jwks) {
                this(iss.toIssuer(), sub.toSubject(), iat, exp, jwks);
        }


        /**
         * Creates a new subordinate statement claims set with the minimum
         * required claims.
         *
         * @param iss  The issuer. Must not be {@code null}.
         * @param sub  The subject. Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param exp  The expiration time. Must not be {@code null}.
         * @param jwks The entity public JWK set. Must not be {@code null}.
         */
        public SubordinateStatementClaimsSet(final Issuer iss,
                                             final Subject sub,
                                             final Date iat,
                                             final Date exp,
                                             final JWKSet jwks) {
                super(iss, sub, iat, exp, jwks);
                if (iss.getValue().equals(sub.getValue())) {
                        throw new IllegalArgumentException("The iss and sub must be different");
                }
                Objects.requireNonNull(jwks);
        }


        /**
         * Creates a new subordinate statement claims set from the specified
         * JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a
         *                        valid subordinate statement claims set.
         */
        public SubordinateStatementClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iss, sub, iat, exp, jwks
                super.validate();

                // iss != sub
                if (getIssuer().getValue().equals(getSubject().getValue())) {
                        throw new ParseException("The iss and sub must be different");
                }

                // constraints
                if (getClaim(CONSTRAINTS_CLAIM_NAME) != null && getConstraints() == null) {
                        throw new ParseException("Invalid " + CONSTRAINTS_CLAIM_NAME);
                }

                // metadata_policy
                if (getClaim(METADATA_POLICY_CLAIM_NAME) != null && getJSONObjectClaim(METADATA_POLICY_CLAIM_NAME) == null) {
                        throw new ParseException("Invalid " + METADATA_POLICY_CLAIM_NAME);
                }

                // metadata_policy_crit
                if (getClaim(METADATA_POLICY_CRIT_CLAIM_NAME) != null && getCriticalMetadataPolicyExtensions() == null) {
                        throw new ParseException("Invalid " + METADATA_POLICY_CRIT_CLAIM_NAME);
                }

                // source_endpoint
                if (getClaim(SOURCE_ENDPOINT_CLAIM_NAME) != null && getSourceEndpointURI() == null) {
                        throw new ParseException("Invalid " + SOURCE_ENDPOINT_CLAIM_NAME);
                }

                // claims not allowed in entity configuration
                if (getClaim(EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME) != null) {
                        throw new ParseException("Subordinate statement must not include " + EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME);
                }

                if (getClaim(EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME) != null) {
                        throw new ParseException("Subordinate statement must not include " + EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME);
                }

                if (getClaim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME) != null) {
                        throw new ParseException("Subordinate statement must not include " + EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME);
                }

                if (getClaim(EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME) != null) {
                        throw new ParseException("Subordinate statement must not include " + EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME);
                }

                if (getClaim(EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME) != null) {
                        throw new ParseException("Subordinate statement must not include " + EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME);
                }
        }


        /**
         * Gets the trust chain constraints. Corresponds to the
         * {@code constraints} claim.
         *
         * @return The trust chain constraints, {@code null} if not specified
         *          or if parsing failed.
         */
        public Constraints getConstraints() {

                JSONObject o = getJSONObjectClaim(CONSTRAINTS_CLAIM_NAME);
                if (o == null) {
                        return null;
                }

                try {
                        return Constraints.parse(o);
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
        public void setConstraints(final Constraints constraints) {

                if (constraints != null) {
                        setClaim(CONSTRAINTS_CLAIM_NAME, constraints.toJSONObject());
                } else {
                        setClaim(CONSTRAINTS_CLAIM_NAME, null);
                }
        }


        /**
         * Gets the entity types for which metadata policies are present.
         *
         * @return The entity types, as an unmodifiable set.
         */
        public Set<EntityType> getMetadataPolicyEntityTypes() {

                Set<EntityType> entityTypes = new HashSet<>();
                JSONObject metadataPolicyJSONObject = getJSONObjectClaim(METADATA_POLICY_CLAIM_NAME);
                if (metadataPolicyJSONObject != null) {
                        for (String entityTypeName: metadataPolicyJSONObject.keySet()) {
                                try {
                                        entityTypes.add(EntityType.parse(entityTypeName));
                                } catch (ParseException e) {
                                        // continue
                                }
                        }
                }
                return Collections.unmodifiableSet(entityTypes);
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

                JSONObject o = getJSONObjectClaim(METADATA_POLICY_CLAIM_NAME);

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
         * Sets the metadata policy for the specified entity type. Corresponds
         * to the {@code metadata_policy} claim.
         *
         * @param type           The entity type. Must not be {@code null}.
         * @param metadataPolicy The metadata policy, {@code null} if not
         *                       specified.
         */
        public void setMetadataPolicy(final EntityType type, final MetadataPolicy metadataPolicy) {

                JSONObject o = getJSONObjectClaim(METADATA_POLICY_CLAIM_NAME);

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
                setClaim(METADATA_POLICY_CLAIM_NAME, o);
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
