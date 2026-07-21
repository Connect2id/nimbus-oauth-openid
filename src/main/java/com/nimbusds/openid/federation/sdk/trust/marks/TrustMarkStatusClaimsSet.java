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

package com.nimbusds.openid.federation.sdk.trust.marks;


import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.federation.sdk.common.OpenIDFederationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;

import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;


/**
 * Trust mark status claims set.
 * <p>Example claims set:
 * <pre>
 *   "iss": "https://www.agid.gov.it",
 *   "trust_mark": "eyJ0eXAiOiJ0cnVzdC1tYXJrK2p3dCIsImFsZyI6IlJTMjU2Iiwia2
 *     lkIjoia29zR20yd3VaaDlER21OeEF0a3VPNDBwUGpwTDMtakNmMU4tcVBPLVllVSJ9.
 *     eyJpc3MiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdCIsInN1YiI6Imh0dHBzOi8
 *     vcnAuZXhhbXBsZS5pdC9zcGlkIiwiaWF0IjoxNTc5NjIxMTYwLCJ0cnVzdF9tYX
 *     JrX3R5cGUiOiJodHRwczovL3d3dy5zcGlkLmdvdi5pdC9jZXJ0aWZpY2F0aW9uL
 *     3JwIiwibG9nb191cmkiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdC90aGVtZXMv
 *     Y3VzdG9tL2FnaWQvbG9nby5zdmciLCJyZWYiOiJodHRwczovL2RvY3MuaXRhbGl
 *     hLml0L2RvY3Mvc3BpZC1jaWUtb2lkYy1kb2NzL2l0L3ZlcnNpb25lLWNvcnJlbn
 *     RlLyJ9.
 *     L_pSh1InEiFAcs3E-1HBM7fNZYwF5ru3UGA_8yc80dGS3sszfA_sbj4AoW_zAJW
 *     QBdZpjxnHBBmybYXFrfZBcqxcedsrvUYrmbt1nPYxbUE54fRRoZK-sJmVqh1GzS
 *     an5nOmkxuAtMinU8k_-aWnPWj83sYe2AzT2mMgkXiz8zhda3jZm8hoxZ4jR6B0Y
 *     AvbMlq2pPWO5OWKdZhiFRMSprwh0GYluQkK0j1aLNMGXD3keMJd2zEoWX9D7w2f
 *     XShAA48W3cNhuXyBVnCoum1K4IWK3s_fx4nIkp6W-V4jCBOpxp7Yo8LZ30o_xpE
 *     OzGTIECGWVR86azOAlwVC8XSiAA",
 *   "iat": 1759897995,
 *   "status": "active"
 * }
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 8.4.2.
 * </ul>
 */
public class TrustMarkStatusClaimsSet extends OpenIDFederationClaimsSet {


        /**
         * The trust mark claim name.
         */
        public static final String TRUST_MARK_CLAIM_NAME = "trust_mark";


        /**
         * The status claim name.
         */
        public static final String STATUS_CLAIM_NAME = "status";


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
                stdClaimNames.add(IAT_CLAIM_NAME);
                stdClaimNames.add(TRUST_MARK_CLAIM_NAME);
                stdClaimNames.add(STATUS_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                Set<String> requiredClaimNames = new HashSet<>();
                requiredClaimNames.add(ISS_CLAIM_NAME);
                requiredClaimNames.add(IAT_CLAIM_NAME);
                requiredClaimNames.add(TRUST_MARK_CLAIM_NAME);
                requiredClaimNames.add(STATUS_CLAIM_NAME);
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
         * Creates a new trust mark status claims set with the minimum required claims.
         *
         * @param iss       The issuer. Must not be {@code null}.
         * @param iat       The issue time. Must not be {@code null}.
         * @param trustMark The trust mark. Must not be {@code null}.
         * @param status    The trust mark status. Must not be {@code null}.
         */
        public TrustMarkStatusClaimsSet(final EntityID iss,
                                        final Date iat,
                                        final TrustMark trustMark,
                                        final TrustMarkStatus status) {

                this(iss.toIssuer(), iat, trustMark, status);
        }


        /**
         * Creates a new trust mark status claims set with the minimum required claims.
         *
         * @param iss       The issuer. Must not be {@code null}.
         * @param iat       The issue time. Must not be {@code null}.
         * @param trustMark The trust mark. Must not be {@code null}.
         * @param status    The trust mark status. Must not be {@code null}.
         */
        public TrustMarkStatusClaimsSet(final Issuer iss,
                                        final Date iat,
                                        final TrustMark trustMark,
                                        final TrustMarkStatus status) {

                super(iat, null);
                setIssuer(iss);
                setClaim(TRUST_MARK_CLAIM_NAME, trustMark.getSignedJWT().serialize());
                setClaim(STATUS_CLAIM_NAME, status.getValue());
        }


        /**
         * Creates a new trust mark status claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid trust mark status
         *                        claims set.
         */
        public TrustMarkStatusClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iat
                super.validate();

                // iss
                if (getIssuer() == null) {
                        throw new ParseException("Missing or invalid " + ISS_CLAIM_NAME);
                }

                // trust_mark
                if (getTrustMark() == null) {
                        throw new ParseException("Missing or invalid " + TRUST_MARK_CLAIM_NAME);
                }

                // status
                if (getStatus() == null) {
                        throw new ParseException("Missing or invalid " + STATUS_CLAIM_NAME);
                }
        }


        /**
         * Gets the trust mark. Corresponds to the {@code trust_mark} claim.
         *
         * @return The trust mark, {@code null} if not specified or parsing failed.
         */
        public TrustMark getTrustMark() {

                String jwtString = getStringClaim(TRUST_MARK_CLAIM_NAME);
                if (jwtString == null) {
                        return null;
                }

                try {
                        return TrustMark.parse(jwtString);
                } catch (ParseException e) {
                        return null;
                }
        }


        /**
         * Gets the trust mark status. Corresponds to the {@code status} claim.
         *
         * @return The status, {@code null} if not specified or parsing failed.
         */
        public TrustMarkStatus getStatus() {

                try {
                        return TrustMarkStatus.parse(getStringClaim(STATUS_CLAIM_NAME));
                } catch (ParseException e) {
                        return null;
                }
        }
}
