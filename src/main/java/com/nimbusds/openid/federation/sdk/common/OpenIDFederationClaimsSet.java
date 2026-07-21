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

package com.nimbusds.openid.federation.sdk.common;


import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;

import java.util.Date;
import java.util.Objects;


/**
 * OpenID Federation JWT claims set.
 */
public abstract class OpenIDFederationClaimsSet extends CommonClaimsSet {


        /**
         * The expiration time claim name.
         */
        public static final String EXP_CLAIM_NAME = "exp";


        /**
         * Creates a new OpenID Federation claims set.
         *
         * @param iat The issue time. Must not be {@code null}.
         * @param exp The expiration time, {@code null} if not specified.
         */
        protected OpenIDFederationClaimsSet(final Date iat, final Date exp) {
                super();
                setIssueTime(Objects.requireNonNull(iat));
                setDateClaim(EXP_CLAIM_NAME, exp);
        }


        /**
         * Creates a new OpenID Federation claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid OpenID Federation
         *                        claims set.
         */
        protected OpenIDFederationClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(JSONObjectUtils.toJSONObject(jwtClaimsSet));
                validate();
        }


        /**
         * Validates this claims set.
         *
         * @throws ParseException If the claims set is invalid.
         */
        protected void validate()
                throws ParseException {

                // iat
                if (getIssueTime() == null) {
                        throw new ParseException("Missing or invalid " + IAT_CLAIM_NAME);
                }
        }


        /**
         * Gets the expiration time. Corresponds to the {@code exp} claim.
         *
         * @return The expiration time, {@code null} if not specified.
         */
        public Date getExpirationTime() {

                return getDateClaim(EXP_CLAIM_NAME);
        }


        @Override
        public JWTClaimsSet toJWTClaimsSet()
                throws ParseException {

                validate();
                return super.toJWTClaimsSet();
        }
}
