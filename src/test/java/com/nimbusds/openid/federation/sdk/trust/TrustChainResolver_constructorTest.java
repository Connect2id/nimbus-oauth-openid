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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.http.ApacheHTTPClient;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.DefaultEntityStatementRetriever;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Date;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.mock;


class TrustChainResolver_constructorTest {


        private static final RSAKey ANCHOR_JWK;


        private static final JWKSet ANCHOR_JWK_SET;


        private static final EntityID ANCHOR_ID = new EntityID("https://federation.com");


        static {
                try {
                        ANCHOR_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("a1")
                                .generate();
                        ANCHOR_JWK_SET = new JWKSet(ANCHOR_JWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static EntityConfigurationBuilder mockEC(final EntityID entityID) {

                return new EntityConfigurationBuilder(entityID);
        }


        private static final class EntityConfigurationBuilder {


                private final EntityID entityID;


                private RSAKey signingJWK;


                private JWKSet jwks;


                private long issuedAtOffsetSeconds;


                private EntityConfigurationBuilder(final EntityID entityID) {

                        this.entityID = entityID;
                }


                EntityConfigurationBuilder signingJWK(final RSAKey signingJWK) {
                        this.signingJWK = signingJWK;
                        return this;
                }


                EntityConfigurationBuilder jwks(final JWKSet jwks) {
                        this.jwks = jwks;
                        return this;
                }


                EntityConfigurationBuilder issuedAtOffsetSeconds(final long issuedAtOffsetSeconds) {
                        this.issuedAtOffsetSeconds = issuedAtOffsetSeconds;
                        return this;
                }


                EntityConfiguration build() {

                        if (signingJWK == null || jwks == null) {
                                throw new IllegalStateException("signingJWK and jwks must be set");
                        }

                        long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                        EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                                entityID,
                                DateUtils.fromSecondsSinceEpoch(nowTS + issuedAtOffsetSeconds),
                                DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                                jwks.toPublicJWKSet());

                        try {
                                return EntityConfiguration.sign(claims, signingJWK);
                        } catch (JOSEException e) {
                                throw new RuntimeException(e);
                        }
                }
        }


        private static Map<EntityID, JWKSet> anchorJWKMap() {
                return Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET);
        }


        private static FederationSettings defaultSettings() {
                return new FederationSettings.Builder(anchorJWKMap()).build();
        }


        @Test
        void jwkMapSettings() {

                assertNotNull(new TrustChainResolver(defaultSettings()));
        }


        @Test
        void customTrustChainRetriever() {

                TrustChainRetriever chainRetriever = mock(TrustChainRetriever.class);

                assertNotNull(new TrustChainResolver(defaultSettings(), chainRetriever));
        }


        @Test
        void customTrustChainRetrieverWithApacheHTTPClient() {

                DefaultEntityStatementRetriever statementRetriever = new DefaultEntityStatementRetriever(
                        new ApacheHTTPClient());
                TrustChainRetriever chainRetriever = new DefaultTrustChainRetriever(statementRetriever, statementRetriever);

                assertNotNull(new TrustChainResolver(defaultSettings(), chainRetriever));
        }


        @Test
        void entityConfigurationSetSettings() {

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                FederationSettings settings = new FederationSettings.Builder(
                        Collections.singleton(anchorEC)).build();

                assertNotNull(new TrustChainResolver(settings));
        }


        @Test
        void nullSettingsRejected() {

                try {
                        new TrustChainResolver(null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }

                TrustChainRetriever chainRetriever = mock(TrustChainRetriever.class);

                try {
                        new TrustChainResolver(null, chainRetriever);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }


        @Test
        void nullRetrieverRejected() {

                try {
                        new TrustChainResolver(defaultSettings(), null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }
}
