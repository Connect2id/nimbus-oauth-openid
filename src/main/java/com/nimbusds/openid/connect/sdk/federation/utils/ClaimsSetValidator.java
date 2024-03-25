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

package com.nimbusds.openid.connect.sdk.federation.utils;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.CommonFederationClaimsSet;

import java.util.Set;


/**
 * Claims set validator.
 */
public class ClaimsSetValidator {


        /**
         * Validates the specified common federation claims set.
         *
         * @param commonClaimsSet The claims set. Must not be {@code null}.
         *
         * @throws ParseException If the claims set is invalid.
         */
        public static void validate(final CommonFederationClaimsSet commonClaimsSet)
                throws ParseException {

                if (commonClaimsSet.getIssuer() == null) {
                        throw new ParseException("Missing or invalid " + CommonFederationClaimsSet.ISS_CLAIM_NAME);
                }

                if (commonClaimsSet.getSubject() == null) {
                        throw new ParseException("Missing or invalid " + CommonFederationClaimsSet.SUB_CLAIM_NAME);
                }

                if (commonClaimsSet.getIssueTime() == null) {
                        throw new ParseException("Missing or invalid " + CommonFederationClaimsSet.IAT_CLAIM_NAME);
                }

                if (commonClaimsSet.getExpirationTime() == null) {
                        throw new ParseException("Missing or invalid " + CommonFederationClaimsSet.EXP_CLAIM_NAME);
                }
        }


        /**
         * Ensures the specified claims set has all required claims.
         *
         * @param claimsSet The claims set. Must not be {@code null}.
         * @param required  The names of the required claims, {@code null} if
         *                  not specified.
         *
         * @throws ParseException If a required claim is missing.
         */
        public static void ensureRequiredClaimsPresence(final ClaimsSet claimsSet,
                                                        final Set<String> required)
                throws ParseException {

                if (CollectionUtils.isEmpty(required)) {
                        return;
                }

                for (String claimName: required) {
                        if (claimsSet.getClaim(claimName) == null) {
                                throw new ParseException("Missing " + claimName);
                        }
                }
        }
}
