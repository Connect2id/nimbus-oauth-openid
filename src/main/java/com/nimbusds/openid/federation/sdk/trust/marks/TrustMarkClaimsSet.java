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

package com.nimbusds.openid.federation.sdk.trust.marks;


import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;

import java.net.URI;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;


/**
 * Trust mark claims set.
 * <p>Example claims set:
 * <pre>
 * {
 *   "iss" : "https://swamid.sunet.se",
 *   "sub" : "https://umu.se/op",
 *   "iat" : 1577833200,
 *   "exp" : 1609369200,
 *   "id"  : "https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf"
 * }
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation 1.0, section 7.1.
 * </ul>
 */
public class TrustMarkClaimsSet extends CommonTrustMarkClaimsSet {


        /**
         * The logo URI claim name.
         */
        public static final String LOGO_URI_CLAIM_NAME = "logo_uri";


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
                stdClaimNames.add(TRUST_MARK_TYPE_CLAIM_NAME);
                stdClaimNames.add(IAT_CLAIM_NAME);
                stdClaimNames.add(LOGO_URI_CLAIM_NAME);
                stdClaimNames.add(EXP_CLAIM_NAME);
                stdClaimNames.add(REF_CLAIM_NAME);
                stdClaimNames.add(DELEGATION_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                Set<String> requiredClaimNames = new HashSet<>();
                requiredClaimNames.add(ISS_CLAIM_NAME);
                requiredClaimNames.add(SUB_CLAIM_NAME);
                requiredClaimNames.add(TRUST_MARK_TYPE_CLAIM_NAME);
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
         * Creates a new trust mark claims set with the minimum required claims.
         *
         * @param iss  The issuer. Must not be {@code null}.
         * @param sub  The subject. Must not be {@code null}.
         * @param type The type. Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param exp  The expiration time, {@code null} if not specified.
         */
        public TrustMarkClaimsSet(final Issuer iss,
                                  final Subject sub,
                                  final TrustMarkType type,
                                  final Date iat,
                                  final Date exp) {

                super(iss, sub, type, iat, exp);
        }


        /**
         * Creates a new trust mark claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid trust mark claims
         *                        set.
         */
        public TrustMarkClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iat, iss, sub, exp, trust_mark_type, ref
                super.validate();

                // logo_uri
                if (getClaim(LOGO_URI_CLAIM_NAME) != null && getLogoURI() == null) {
                        throw new ParseException("Invalid " + LOGO_URI_CLAIM_NAME);
                }

                // delegation
                if (getClaim(DELEGATION_CLAIM_NAME) != null && getDelegation() == null) {
                        throw new ParseException("Invalid " + DELEGATION_CLAIM_NAME);
                }
        }


        /**
         * Gets the mark / logo URI. Corresponds to the {@code logo_uri} claim.
         *
         * @return The mark / logo URI, {@code null} if not specified or parsing failed.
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
         * Gets the delegation. Corresponds to the {@code delegation} claim.
         *
         * @return The delegation, {@code null} if not specified or parsing failed.
         */
        public TrustMarkDelegation getDelegation() {

                String jwtString = getStringClaim(DELEGATION_CLAIM_NAME);
                if (jwtString == null) {
                        return null;
                }

                try {
                        return TrustMarkDelegation.parse(jwtString);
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
}
