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
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.trust.marks.*;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Entity configuration claims set.
 * <p>
 * Standard claims:
 * <ul>
 * <li>iss (required)
 * <li>sub (required)
 * <li>iat (required)
 * <li>exp (required)
 * <li>jwks (required, unless the trust profile permits leaf entities to omit
 * it)
 * <li>authority_hints (optional)
 * <li>trust_anchor_hints (optional)
 * <li>trust_marks (optional)
 * <li>trust_mark_issuers (optional)
 * <li>trust_mark_owners (optional)
 * </ul>
 * <p>
 * Example entity configuration claims set:
 * <pre>
 * {
 *   "iss": "https://rp.sunet.se",
 *   "sub": "https://rp.sunet.se",
 *   "iat": 1516239022,
 *   "exp": 1516843822,
 *   "metadata": {
 *     "openid_relying_party": {
 *       "application_type": "web",
 *       "redirect_uris": [ "https://rp.sunet.se/callback" ],
 *       "organization_name": "SUNET",
 *       "logo_uri": "https://www.sunet.se/sunet/images/32x32.png",
 *       "grant_types": [ "authorization_code", "implicit" ],
 *       "signed_jwks_uri": "https://rp.sunet.se/signed_jwks.jose",
 *       "jwks_uri": "https://rp.sunet.se/jwks.json",
 *       "client_registration_types": [ "automatic" ]
 *     }
 *   },
 *   "jwks": {
 *     "keys": [
 *       {
 *         "alg": "RS256",
 *         "e": "AQAB",
 *         "kid": "Ge7hs3smulgio8glvURJadmj...",
 *         "kty": "RSA",
 *         "n": "iE0ZGqI4TNopx52dGHm0EYhl...",
 *         "use": "sig"
 *       }
 *     ]
 *   },
 *   "authority_hints": [ "https://edugain.org/federation" ]
 * }
 * </pre>
 * <p>
 * Related specifications:
 * <ul>
 * <li>OpenID Federation 1.0, section 3.1.2.
 * </ul>
 */
public class EntityConfigurationClaimsSet extends EntityStatementClaimsSet {


        /**
         * The authority hints claim name.
         */
        public static final String AUTHORITY_HINTS_CLAIM_NAME = "authority_hints";


        /**
         * The authority hints claim name.
         */
        public static final String TRUST_ANCHOR_HINTS_CLAIM_NAME = "trust_anchor_hints";


        /**
         * The trust marks claim name.
         */
        public static final String TRUST_MARKS_CLAIM_NAME = "trust_marks";


        /**
         * The trust mark issuers claim name.
         */
        public static final String TRUST_MARK_ISSUERS_CLAIM_NAME = "trust_mark_issuers";


        /**
         * The trust mark owners claim name.
         */
        public static final String TRUST_MARK_OWNERS_CLAIM_NAME = "trust_mark_owners";


        /**
         * The names of the standard top-level claims.
         */
        private static final Set<String> STD_CLAIM_NAMES;


        /**
         * The names of the required top-level claims.
         */
        private static final Set<String> REQUIRED_CLAIM_NAMES;


        static {
                Set<String> stdClaimNames = new HashSet<>(EntityStatementClaimsSet.getStandardClaimNames());
                stdClaimNames.add(AUTHORITY_HINTS_CLAIM_NAME);
                stdClaimNames.add(TRUST_ANCHOR_HINTS_CLAIM_NAME);
                stdClaimNames.add(TRUST_MARKS_CLAIM_NAME);
                stdClaimNames.add(TRUST_MARK_ISSUERS_CLAIM_NAME);
                stdClaimNames.add(TRUST_MARK_OWNERS_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                Set<String> requiredClaimNames = new HashSet<>(EntityStatementClaimsSet.getRequiredClaimNames());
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
         * Creates a new entity configuration claims set with the minimum required claims.
         *
         * @param entityID The issuer and subject. Must not be {@code null}.
         * @param iat      The issue time. Must not be {@code null}.
         * @param exp      The expiration time. Must not be {@code null}.
         * @param jwks     The entity public JWK set. May be {@code null} for leaf entities when
         *                 permitted by the OpenID Federation profile.
         */
        public EntityConfigurationClaimsSet(final EntityID entityID,
                                            final Date iat,
                                            final Date exp,
                                            final JWKSet jwks) {
                super(entityID.toIssuer(), entityID.toSubject(), iat, exp, jwks);
        }


        /**
         * Creates a new entity configuration claims set with the minimum required claims.
         *
         * @param sub  The subject (and issuer). Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param exp  The expiration time. Must not be {@code null}.
         * @param jwks The entity public JWK set. May be {@code null} for leaf entities when
         *             permitted by the OpenID Federation profile.
         */
        public EntityConfigurationClaimsSet(final Subject sub,
                                            final Date iat,
                                            final Date exp,
                                            final JWKSet jwks) {
                super(new Issuer(sub), sub, iat, exp, jwks);
        }


        /**
         * Creates a new empty entity configuration claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid entity
         *                        configuration claims set.
         */
        public EntityConfigurationClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iss, sub, iat, exp, jwks
                super.validate();

                // iss == sub
                if (!getIssuer().getValue().equals(getSubject().getValue())) {
                        throw new ParseException("Entity configuration " + ISS_CLAIM_NAME + " must be equal to "
                                                         + SUB_CLAIM_NAME);
                }

                // authority_hints
                List<EntityID> authorityHints = getAuthorityHints();
                if (authorityHints == null && getClaim(AUTHORITY_HINTS_CLAIM_NAME) != null) {
                        throw new ParseException("Invalid " + AUTHORITY_HINTS_CLAIM_NAME);
                }
                if (authorityHints != null && authorityHints.isEmpty()) {
                        throw new ParseException(
                                "Entity configuration " + AUTHORITY_HINTS_CLAIM_NAME + " must not be empty");
                }

                // trust_anchor_hints
                List<EntityID> trustAnchorHints = getTrustAnchorHints();
                if (trustAnchorHints == null && getClaim(TRUST_ANCHOR_HINTS_CLAIM_NAME) != null) {
                        throw new ParseException("Invalid " + TRUST_ANCHOR_HINTS_CLAIM_NAME);
                }
                if (trustAnchorHints != null && trustAnchorHints.isEmpty()) {
                        throw new ParseException(
                                "Entity configuration " + TRUST_ANCHOR_HINTS_CLAIM_NAME + " must not be empty");
                }

                // trust_marks
                List<TrustMarkEntry> trustMarks = getTrustMarks();
                if (trustMarks == null && getClaim(TRUST_MARKS_CLAIM_NAME) != null) {
                        throw new ParseException("Invalid " + TRUST_MARKS_CLAIM_NAME);
                }

                // trust_mark_issuers
                Map<TrustMarkType, List<EntityID>> tmIssuers = getTrustMarkIssuers();
                if (tmIssuers == null && getClaim(TRUST_MARK_ISSUERS_CLAIM_NAME) != null) {
                        throw new ParseException("Invalid " + TRUST_MARK_ISSUERS_CLAIM_NAME);
                }

                // trust_mark_owners
                Map<TrustMarkType, TrustMarkOwner> tmOwners = getTrustMarkOwners();
                if (tmOwners == null && getClaim(TRUST_MARK_OWNERS_CLAIM_NAME) != null) {
                        throw new ParseException("Invalid " + TRUST_MARK_OWNERS_CLAIM_NAME);
                }

                // claims not allowed in entity configuration
                if (getClaim(SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME) != null) {
                        throw new ParseException("Entity configuration must not include "
                                                         + SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME);
                }

                if (getClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME) != null) {
                        throw new ParseException("Entity configuration must not include "
                                                         + SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME);
                }

                if (getClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME) != null) {
                        throw new ParseException("Entity configuration must not include "
                                                         + SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME);
                }

                if (getClaim(SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME) != null) {
                        throw new ParseException("Entity configuration must not include "
                                                         + SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME);
                }
        }


        /**
         * Gets the entity IDs of the immediate superiors designated as authority hints. Corresponds
         * to the {@code authority_hints} claim.
         *
         * @return The authority hints, {@code null} for a trust anchor or if parsing failed.
         */
        public List<EntityID> getAuthorityHints() {

                List<String> strings = getStringListClaim(AUTHORITY_HINTS_CLAIM_NAME);

                if (CollectionUtils.isEmpty(strings)) {
                        // Empty JSON array [] prohibited
                        return null;
                }

                List<EntityID> superiors = new LinkedList<>();
                for (String s: strings) {
                        superiors.add(new EntityID(s));
                }
                return superiors;
        }


        /**
         * Sets the entity IDs of the immediate superiors designated as authority hints. Corresponds
         * to the {@code authority_hints} claim.
         *
         * @param authorityHints The authority hints, {@code null} or empty list for a trust
         *                       anchor.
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
         * Gets the entity IDs of the trusted anchors. Corresponds to the {@code trust_anchor_hints}
         * claim.
         *
         * @return The trust anchor hints, {@code null} for a trust anchor or if parsing failed.
         */
        public List<EntityID> getTrustAnchorHints() {

                List<String> strings = getStringListClaim(TRUST_ANCHOR_HINTS_CLAIM_NAME);

                if (CollectionUtils.isEmpty(strings)) {
                        // Empty JSON array [] prohibited
                        return null;
                }

                List<EntityID> anchors = new LinkedList<>();
                for (String s: strings) {
                        anchors.add(new EntityID(s));
                }
                return anchors;
        }


        /**
         * Sets the entity IDs of the trusted anchors. Corresponds to the {@code trust_anchor_hints}
         * claim.
         *
         * @param trustAnchorHints The trust anchor hints, {@code null} or empty list for a trust
         *                         anchor.
         */
        public void setTrustAnchorHints(final List<EntityID> trustAnchorHints) {

                // Empty JSON array [] prohibited
                if (CollectionUtils.isNotEmpty(trustAnchorHints)) {
                        setClaim(TRUST_ANCHOR_HINTS_CLAIM_NAME, Identifier.toStringList(trustAnchorHints));
                } else {
                        setClaim(TRUST_ANCHOR_HINTS_CLAIM_NAME, null);
                }
        }


        /**
         * Gets the trust marks. Corresponds to the {@code trust_marks} claim.
         *
         * @return The trust marks, {@code null} if not specified or parsing failed.
         */
        public List<TrustMarkEntry> getTrustMarks() {

                return TrustMarkUtils.getTrustMarkEntries(this);
        }


        /**
         * Gets the trust mark types. The types are obtained from the {@code trust_marks} claim.
         *
         * @return The trust mark types, empty list if none found.
         */
        public List<TrustMarkType> getTrustMarkTypes() {

                return TrustMarkUtils.getTrustMarkTypes(this);
        }


        /**
         * Gets the first trust mark with the specified type. The trust mark is searched in the
         * {@code trust_marks} claim.
         *
         * @param type The trust mark type. Must not be {@code null}.
         *
         * @return The trust mark, {@code null} if not found or parsing failed.
         */
        public TrustMark getTrustMarkByType(final TrustMarkType type) {

                return TrustMarkUtils.getTrustMarkByType(this, type);
        }


        /**
         * Gets the trust marks with the specified type. The trust marks are searched in the
         * {@code trust_marks} claim.
         *
         * @param type The trust mark type. Must not be {@code null}.
         *
         * @return empty list if none or parsing failed.
         */
        public List<TrustMark> getTrustMarksByType(final TrustMarkType type) {

                return TrustMarkUtils.getTrustMarksByType(this, type);
        }


        /**
         * Sets the trust marks. Corresponds to the {@code trust_marks} claim.
         *
         * @param trustMarks The trust marks, {@code null} if not specified.
         */
        public void setTrustMarks(final List<TrustMarkEntry> trustMarks) {

                if (trustMarks != null) {
                        JSONArray array = new JSONArray();
                        for (TrustMarkEntry en: trustMarks) {
                                array.add(en.toJSONObject());
                        }
                        setClaim(TRUST_MARKS_CLAIM_NAME, array);
                } else {
                        setClaim(TRUST_MARKS_CLAIM_NAME, null);
                }
        }


        /**
         * Gets the trust mark issuers. Corresponds to the {@code trust_mark_issuers} claim.
         *
         * @return The trust mark issuers, {@code null} if not specified or parsing failed.
         */
        public Map<TrustMarkType, List<EntityID>> getTrustMarkIssuers() {

                JSONObject o = getJSONObjectClaim(TRUST_MARK_ISSUERS_CLAIM_NAME);
                if (o == null) {
                        return null;
                }

                Map<TrustMarkType, List<EntityID>> tmIssuers = new LinkedHashMap<>();
                for (String tmTypeString: o.keySet()) {
                        try {
                                List<EntityID> issuerList = new LinkedList<>();
                                for (String entityIDString: JSONObjectUtils.getStringList(o, tmTypeString)) {
                                        issuerList.add(EntityID.parse(entityIDString));
                                }
                                tmIssuers.put(TrustMarkType.parse(tmTypeString), issuerList);
                        } catch (ParseException e) {
                                // continue
                        }
                }
                return tmIssuers;
        }


        /**
         * Sets the trust marks issuers. Corresponds to the {@code trust_mark_issuers} claim.
         *
         * @param tmIssuers The trust mark issuers, {@code null} if not specified.
         */
        public void setTrustMarkIssuers(final Map<TrustMarkType, List<EntityID>> tmIssuers) {

                if (tmIssuers != null) {
                        JSONObject jsonObject = new JSONObject();
                        for (Map.Entry<TrustMarkType, List<EntityID>> en: tmIssuers.entrySet()) {
                                jsonObject.put(en.getKey().getValue(), EntityID.toStringList(en.getValue()));
                        }
                        setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, jsonObject);
                } else {
                        setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, null);
                }
        }


        /**
         * Gets the trust mark owners. Corresponds to the {@code trust_mark_owners} claim.
         *
         * @return The trust marks owners, {@code null} if not specified or parsing failed.
         */
        public Map<TrustMarkType, TrustMarkOwner> getTrustMarkOwners() {

                List<TrustMarkOwnerEntry> entries = getTrustMarkOwnerEntries();

                if (entries == null) {
                        return null;
                }

                Map<TrustMarkType, TrustMarkOwner> tmOwners = new LinkedHashMap<>();

                for (TrustMarkOwnerEntry en: entries) {
                        tmOwners.put(en.getKey(), en.getValue());
                }

                return tmOwners;
        }


        /**
         * Sets the trust mark owners. Corresponds to the {@code trust_mark_owners} claim.
         *
         * @param tmOwners The trust mark owners, {@code null} if not specified.
         */
        public void setTrustMarkOwners(final Map<TrustMarkType, TrustMarkOwner> tmOwners) {

                if (tmOwners != null) {
                        List<TrustMarkOwnerEntry> entries = new LinkedList<>();
                        for (Map.Entry<TrustMarkType, TrustMarkOwner> en: tmOwners.entrySet()) {
                                entries.add(new TrustMarkOwnerEntry(en.getKey(), en.getValue()));
                        }
                        setTrustMarkOwnerEntries(entries);
                } else {
                        setTrustMarkOwnerEntries(null);
                }
        }


        /**
         * Gets the trust mark owner entries. Corresponds to the {@code trust_mark_owners} claim.
         *
         * @return The trust mark owner entries, {@code null} if not specified or parsing failed.
         */
        public List<TrustMarkOwnerEntry> getTrustMarkOwnerEntries() {

                JSONObject o = getJSONObjectClaim(TRUST_MARK_OWNERS_CLAIM_NAME);

                if (o == null) {
                        return null;
                }

                List<TrustMarkOwnerEntry> entries = new LinkedList<>();

                for (Map.Entry<String, Object> en: o.entrySet()) {
                        try {
                                entries.add(TrustMarkOwnerEntry.parse(en));
                        } catch (ParseException e) {
                                // continue
                        }
                }

                return entries;
        }


        /**
         * Sets the trust mark owner entries. Corresponds to the {@code trust_mark_owners} claim.
         *
         * @param entries The trust mark owner entries, {@code null} if not specified.
         */
        public void setTrustMarkOwnerEntries(final Collection<TrustMarkOwnerEntry> entries) {

                if (entries != null) {
                        JSONObject jsonObject = new JSONObject();
                        for (TrustMarkOwnerEntry en: entries) {
                                jsonObject.put(en.getKey().getValue(), en.getValue().toJSONObject());
                        }
                        setClaim(TRUST_MARK_OWNERS_CLAIM_NAME, jsonObject);
                } else {
                        setClaim(TRUST_MARK_OWNERS_CLAIM_NAME, null);
                }
        }
}
