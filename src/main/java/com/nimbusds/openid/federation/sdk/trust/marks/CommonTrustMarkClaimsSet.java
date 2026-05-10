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
import com.nimbusds.openid.federation.sdk.common.EntityIdentifiedClaimsSet;

import java.net.URI;
import java.util.Date;


/**
 * Common trust mark and trust mark delegation claims set.
 */
abstract class CommonTrustMarkClaimsSet extends EntityIdentifiedClaimsSet {


        /**
         * The trust mark type claim name.
         */
        public static final String TRUST_MARK_TYPE_CLAIM_NAME = "trust_mark_type";


        /**
         * The reference claim name.
         */
        public static final String REF_CLAIM_NAME = "ref";


        /**
         * Creates a new common trust mark and trust mark delegation claims set
         * with the minimum required claims.
         *
         * @param iss  The issuer. Must not be {@code null}.
         * @param sub  The subject. Must not be {@code null}.
         * @param type The type. Must not be {@code null}.
         * @param iat  The issue time. Must not be {@code null}.
         * @param exp  The expiration time, {@code null} if not specified.
         */
        public CommonTrustMarkClaimsSet(final Issuer iss,
                                        final Subject sub,
                                        final TrustMarkType type,
                                        final Date iat,
                                        final Date exp) {

                super(iss, sub, iat, exp);
                setClaim(TRUST_MARK_TYPE_CLAIM_NAME, type.getValue());
        }


        /**
         * Creates a new common trust mark and trust mark delegation claims set
         * from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a
         * 	                  valid claims set.
         */
        public CommonTrustMarkClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        @Override
        protected void validate()
                throws ParseException {

                // iat, iss, sub
                super.validate();

                // exp
                if (getClaim(EXP_CLAIM_NAME) != null && getExpirationTime() == null) {
                        throw new ParseException("Missing or invalid " + EXP_CLAIM_NAME);
                }

                // trust_mark_type
                if (getType() == null) {
                        throw new ParseException("Missing or invalid " + TRUST_MARK_TYPE_CLAIM_NAME);
                }

                // ref
                if (getClaim(REF_CLAIM_NAME) != null && getReference() == null) {
                        throw new ParseException("Invalid " + REF_CLAIM_NAME);
                }
        }


        /**
         * Returns the type. Corresponds to the {@code trust_mark_type} claim.
         *
         * @return The type, {@code null} if not specified or parsing failed.
         */
        public TrustMarkType getType() {

                return TrustMarkType.parseOptional(getStringClaim(TRUST_MARK_TYPE_CLAIM_NAME));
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
}
