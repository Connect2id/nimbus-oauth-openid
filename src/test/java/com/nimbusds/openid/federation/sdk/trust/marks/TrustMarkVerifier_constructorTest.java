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

import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.EntityStatementRetriever;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.mock;


class TrustMarkVerifier_constructorTest {


        @Test
        void constructorWithoutPermittedAlgs() {

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                new TrustMarkVerifier(retriever);
        }


        @Test
        void constructorWithPermittedAlgs() {

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                new TrustMarkVerifier(retriever, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        @Test
        void nullPermittedAlgsRejected() {

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        new TrustMarkVerifier(retriever, null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }


        @Test
        void nullRetrieverRejected() {

                try {
                        new TrustMarkVerifier(null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }
}
