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
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;

import java.util.Date;
import java.util.Objects;


/**
 * Entity-identified claims set.
 */
public abstract class EntityIdentifiedClaimsSet extends OpenIDFederationClaimsSet {


        /**
         * Creates a new entity-identified claims set.
         *
         * @param iss The issuer. Must not be {@code null}.
         * @param sub The subject. Must not be {@code null}.
         * @param iat The issue time. Must not be {@code null}.
         * @param exp The expiration time, {@code null} if not specified.
         */
        protected EntityIdentifiedClaimsSet(final Issuer iss,
                                            final Subject sub,
                                            final Date iat,
                                            final Date exp) {
                super(iat, exp);
                setIssuer(Objects.requireNonNull(iss));
                setSubject(Objects.requireNonNull(sub));
        }


        /**
         * Creates a new entity-identified claims set from the specified JWT claim set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a valid entity-identified
         *                        claims set.
         */
        protected EntityIdentifiedClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {
                super(jwtClaimsSet);
                validate();
        }


        /**
         * Returns the issuer as entity ID. Corresponds to the {@code iss} claim.
         *
         * @return The issuer as entity ID.
         */
        public EntityID getIssuerEntityID() {

                return new EntityID(getIssuer().getValue());
        }


        /**
         * Returns the subject as entity ID. Corresponds to the {@code sub} claim.
         *
         * @return The subject as entity ID.
         */
        public EntityID getSubjectEntityID() {

                return new EntityID(getSubject().getValue());
        }


        /**
         * Returns {@code true} if the claims set is expired according to the {@code exp}
         * (expiration time) claim.
         * <p>
         * If {@code exp} is not specified the expiration check is skipped and {@code false} is
         * returned.
         *
         * @param now The current time. Must not be {@code null}.
         *
         * @return {@code true} if the claims set is expired, else {@code false}.
         */
        public boolean isExpired(final Date now) {

                Date exp = getExpirationTime();
                return exp != null && now.after(exp);
        }


        /**
         * Returns {@code true} if the claims set is within the validity window as bounded by the
         * {@code iat} (issued-at time) and {@code exp} (expiration time) claims.
         * <p>
         * If {@code iat} is not specified the issued-at check is skipped. If {@code exp} is not
         * specified the expiration check is skipped. If checks are skipped {@code true} is
         * returned.
         *
         * @param now The current time. Must not be {@code null}.
         *
         * @return {@code true} if the claims set is within the validity window, else {@code false}.
         */
        public boolean isWithinValidityWindow(final Date now) {

                Date iat = getIssueTime();

                if (iat != null && !now.after(iat)) {
                        return false;
                }

                return !isExpired(now);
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

                // sub
                if (getSubject() == null) {
                        throw new ParseException("Missing or invalid " + SUB_CLAIM_NAME);
                }
        }
}
