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


import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.federation.sdk.trust.InvalidTrustChainException;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMark;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkEntry;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkUtils;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Resolved entity statement claims set.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.3.2.
 * </ul>
 */
public class ResolvedEntityStatementClaimsSet extends EntityWithMetadataClaimsSet {


        /**
         * The trust chain claim name.
         */
        public static final String TRUST_CHAIN_CLAIM_NAME = "trust_chain";


        /**
         * The trust marks claim name.
         */
        public static final String TRUST_MARKS_CLAIM_NAME = EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME;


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
                stdClaimNames.add(TRUST_CHAIN_CLAIM_NAME);
                stdClaimNames.add(TRUST_MARKS_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                Set<String> requiredClaimNames = new HashSet<>();
                requiredClaimNames.add(ISS_CLAIM_NAME);
                requiredClaimNames.add(SUB_CLAIM_NAME);
                requiredClaimNames.add(IAT_CLAIM_NAME);
                requiredClaimNames.add(EXP_CLAIM_NAME);
                requiredClaimNames.add(METADATA_CLAIM_NAME);
                requiredClaimNames.add(TRUST_CHAIN_CLAIM_NAME);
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
         * Creates a new resolved entity statement claims set with the minimum required claims.
         *
         * @param iss        The issuer. Must not be {@code null}.
         * @param sub        The subject. Must not be {@code null}.
         * @param iat        The issue time. Must not be {@code null}.
         * @param exp        The expiration time. Must not be {@code null}.
         * @param metadata   The entity metadata. Must not be {@code null}.
         * @param trustChain The trust chain. Must not be {@code null}.
         */
        public ResolvedEntityStatementClaimsSet(final EntityID iss,
                                                final EntityID sub,
                                                final Date iat,
                                                final Date exp,
                                                final Map<EntityType, JSONObject> metadata,
                                                final TrustChain trustChain) {

                this(iss.toIssuer(), sub.toSubject(), iat, exp, metadata, trustChain);
        }


        /**
         * Creates a new resolved entity statement claims set with the minimum required claims.
         *
         * @param iss        The issuer. Must not be {@code null}.
         * @param sub        The subject. Must not be {@code null}.
         * @param iat        The issue time. Must not be {@code null}.
         * @param exp        The expiration time. Must not be {@code null}.
         * @param metadata   The entity metadata. Must not be {@code null}.
         * @param trustChain The trust chain. Must not be {@code null}.
         */
        public ResolvedEntityStatementClaimsSet(final Issuer iss,
                                                final Subject sub,
                                                final Date iat,
                                                final Date exp,
                                                final Map<EntityType, JSONObject> metadata,
                                                final TrustChain trustChain) {

                super(iss, sub, iat, Objects.requireNonNull(exp));

                JSONObject metadataObject = new JSONObject();
                for (Map.Entry<EntityType, JSONObject> en: metadata.entrySet()) {
                        metadataObject.put(en.getKey().getValue(), en.getValue());
                }
                setClaim(METADATA_CLAIM_NAME, metadataObject);

                setClaim(TRUST_CHAIN_CLAIM_NAME, trustChain.toSerializedJWTs());
        }


        /**
         * Creates a new resolved entity statement claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid resolved entity
         *                        statement claims set.
         */
        public ResolvedEntityStatementClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {

                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iss, sub, iat, exp, metadata (general validity)
                super.validate();

                // metadata
                if (getJSONObjectClaim(METADATA_CLAIM_NAME) == null) {
                        throw new ParseException("Missing or invalid " + METADATA_CLAIM_NAME);
                }

                // trust_chain
                if (getTrustChain() == null) {
                        throw new ParseException("Missing or invalid " + TRUST_CHAIN_CLAIM_NAME);
                }
        }


        /**
         * Gets the trust chain. Corresponds to the {@code trust_chain} claim.
         *
         * @return The trust chain, {@code null} if not specified or parsing failed.
         */
        public TrustChain getTrustChain() {

                List<String> chainJWTs = getStringListClaim(TRUST_CHAIN_CLAIM_NAME);

                if (CollectionUtils.isEmpty(chainJWTs)) {
                        return null;
                }

                try {
                        return TrustChain.parseSerialized(chainJWTs);
                } catch (ParseException | InvalidTrustChainException e) {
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
         * Gets a trust mark with the specified type. The trust mark is searched in the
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
}
