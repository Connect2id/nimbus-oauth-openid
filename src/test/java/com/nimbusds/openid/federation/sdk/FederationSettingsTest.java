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

package com.nimbusds.openid.federation.sdk;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.trust.TrustChainRetrieverSettings;
import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class FederationSettingsTest {


        private static final EntityID ANCHOR_ID = new EntityID("https://federation.com");


        private static final RSAKey ANCHOR_JWK;


        private static final JWKSet ANCHOR_JWK_SET;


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


        private static Map<EntityID, JWKSet> anchorJWKMap() {
                return Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET);
        }


        private static EntityConfiguration anchorEC() {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                        ANCHOR_ID,
                        DateUtils.fromSecondsSinceEpoch(nowTS),
                        DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                        ANCHOR_JWK_SET.toPublicJWKSet());

                try {
                        return EntityConfiguration.sign(claims, ANCHOR_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void defaultPermittedJWSAlgs() {

                assertSame(JWSAlgorithm.RS256, FederationSettings.DEFAULT_JWS_ALG);
                assertTrue(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS.contains(JWSAlgorithm.RS256));
                assertFalse(FederationSettings.DEFAULT_PERMITTED_JWS_ALGS.contains(JWSAlgorithm.ES256));

                FederationSettings built = new FederationSettings.Builder(anchorJWKMap()).build();
                assertTrue(built.getPermittedJWSAlgs().contains(JWSAlgorithm.RS256));
                assertFalse(built.getPermittedJWSAlgs().contains(JWSAlgorithm.ES256));
                assertSame(TrustChainRetrieverSettings.DEFAULT, built.getTrustChainRetrieverSettings());
        }


        @Test
        void builderFromTrustAnchors() {

                FederationSettings settings = new FederationSettings.Builder(anchorJWKMap()).build();

                assertEquals(anchorJWKMap(), settings.getTrustAnchors());
                assertNull(settings.getTrustAnchorEntityConfigurations());
        }


        @Test
        void builderFromTrustAnchorEntityConfigurations() {

                EntityConfiguration anchorEC = anchorEC();
                FederationSettings settings = new FederationSettings.Builder(
                        Collections.singleton(anchorEC)).build();

                assertNull(settings.getTrustAnchors());
                assertEquals(anchorEC, settings.getTrustAnchorEntityConfigurations().get(ANCHOR_ID));
        }


        @Test
        void customPermittedJWSAlgsAndRetrieverSettings() {

                TrustChainRetrieverSettings retrieverSettings = new TrustChainRetrieverSettings.Builder()
                        .maxPathLength(5)
                        .build();

                FederationSettings settings = new FederationSettings.Builder(anchorJWKMap())
                        .permittedJWSAlgs(Collections.singletonList(JWSAlgorithm.ES256))
                        .trustChainRetrieverSettings(retrieverSettings)
                        .build();

                assertEquals(anchorJWKMap(), settings.getTrustAnchors());
                assertTrue(settings.getPermittedJWSAlgs().contains(JWSAlgorithm.ES256));
                assertEquals(5, settings.getTrustChainRetrieverSettings().getMaxPathLength());
        }


        @Test
        void customPermittedJWSAlgs() {

                FederationSettings settings = new FederationSettings.Builder(anchorJWKMap())
                        .permittedJWSAlgs(Arrays.asList(JWSAlgorithm.ES256, JWSAlgorithm.ES384))
                        .build();

                assertTrue(settings.getPermittedJWSAlgs().contains(JWSAlgorithm.ES256));
                assertTrue(settings.getPermittedJWSAlgs().contains(JWSAlgorithm.ES384));
                assertFalse(settings.getPermittedJWSAlgs().contains(JWSAlgorithm.RS256));
        }


        @Test
        void emptyPermittedJWSAlgsNoOpUsesDefault() {

                FederationSettings settings = new FederationSettings.Builder(anchorJWKMap())
                        .permittedJWSAlgs(Collections.emptyList())
                        .build();

                assertTrue(settings.getPermittedJWSAlgs().contains(JWSAlgorithm.RS256));
                assertFalse(settings.getPermittedJWSAlgs().contains(JWSAlgorithm.ES256));
        }


        @Test
        void nullTrustAnchorJWKSetRejected() {

                try {
                        new FederationSettings.Builder(Collections.singletonMap(ANCHOR_ID, null));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors map must not contain null JWK sets", e.getMessage());
                }
        }


        @Test
        void nullTrustAnchorEntityConfigurationJWKSetRejected() {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                        ANCHOR_ID,
                        DateUtils.fromSecondsSinceEpoch(nowTS),
                        DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                        null);

                try {
                        EntityConfiguration ec = EntityConfiguration.sign(claims, ANCHOR_JWK);
                        new FederationSettings.Builder(Collections.singleton(ec));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals(
                                "The trust anchor entity configuration must contain a JWK set: " + ANCHOR_ID,
                                e.getMessage());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void emptyTrustAnchorsMapRejected() {

                try {
                        new FederationSettings.Builder(Collections.emptyMap());
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }

                try {
                        new FederationSettings.Builder((Map<EntityID, JWKSet>)null);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }
        }


        @Test
        void emptyTrustAnchorEntityConfigurationsRejected() {

                try {
                        new FederationSettings.Builder(Collections.emptySet());
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchor entity configurations must not be empty", e.getMessage());
                }
        }


        @Test
        void duplicateTrustAnchorEntityIDRejected() {

                Set<EntityConfiguration> trustAnchorECs = new HashSet<>();
                trustAnchorECs.add(anchorEC());

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                        ANCHOR_ID,
                        DateUtils.fromSecondsSinceEpoch(nowTS + 1),
                        DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                        ANCHOR_JWK_SET.toPublicJWKSet());
                try {
                        trustAnchorECs.add(EntityConfiguration.sign(claims, ANCHOR_JWK));
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }

                try {
                        new FederationSettings.Builder(trustAnchorECs);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("Duplicate trust anchor entity ID: " + ANCHOR_ID, e.getMessage());
                }
        }


        @Test
        void duplicateAlgorithm() {

                try {
                        new FederationSettings.Builder(anchorJWKMap())
                                .permittedJWSAlgs(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.RS256))
                                .build();
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("Duplicate JWS algorithm: RS256", e.getMessage());
                }
        }


        @Test
        void noneAlgorithm() {

                try {
                        new FederationSettings.Builder(anchorJWKMap())
                                .permittedJWSAlgs(Collections.singletonList(JWSAlgorithm.parse("none")))
                                .build();
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("JWS algorithm must not be none", e.getMessage());
                }
        }


        @Test
        void nullAlgorithmItem() {

                try {
                        new FederationSettings.Builder(anchorJWKMap())
                                .permittedJWSAlgs(Arrays.asList(JWSAlgorithm.RS256, null))
                                .build();
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The collection must not contain null items", e.getMessage());
                }
        }
}
