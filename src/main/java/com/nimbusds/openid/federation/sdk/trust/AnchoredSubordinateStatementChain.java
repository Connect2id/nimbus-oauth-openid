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

package com.nimbusds.openid.federation.sdk.trust;


import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;

import java.util.List;
import java.util.Objects;


/**
 * Subordinate statement chain terminating at a trust anchor.
 */
final class AnchoredSubordinateStatementChain {


        private final List<SubordinateStatement> subordinateStatements;


        private final EntityConfiguration trustAnchorEC;


        /**
         * Creates a new anchored subordinate statement chain.
         *
         * @param subordinateStatements The subordinate statements. Must contain at least one
         *                              statement.
         * @param trustAnchorEC         The trust anchor entity configuration.
         */
        AnchoredSubordinateStatementChain(final List<SubordinateStatement> subordinateStatements,
                                          final EntityConfiguration trustAnchorEC) {
                if (subordinateStatements.isEmpty()) {
                        throw new IllegalArgumentException("The subordinate statements must not be empty");
                }
                this.subordinateStatements = subordinateStatements;
                this.trustAnchorEC = Objects.requireNonNull(trustAnchorEC);
        }


        /**
         * Returns the subordinate statements.
         *
         * @return The subordinate statements.
         */
        List<SubordinateStatement> getSubordinateStatements() {
                return subordinateStatements;
        }


        /**
         * Returns the trust anchor entity configuration.
         *
         * @return The trust anchor entity configuration.
         */
        EntityConfiguration getTrustAnchorEntityConfiguration() {
                return trustAnchorEC;
        }
}
