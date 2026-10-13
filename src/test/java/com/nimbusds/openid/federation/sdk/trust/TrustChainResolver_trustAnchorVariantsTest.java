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
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.*;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.*;


class TrustChainResolver_trustAnchorVariantsTest {


        private static final RSAKey ANCHOR_JWK;


        private static final JWKSet ANCHOR_JWK_SET;


        private static final RSAKey ANCHOR2_JWK;


        private static final JWKSet ANCHOR2_JWK_SET;


        private static final RSAKey LEAF_JWK;


        private static final JWKSet LEAF_JWK_SET;


        static {
                try {
                        ANCHOR_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("a1")
                                .generate();
                        ANCHOR_JWK_SET = new JWKSet(ANCHOR_JWK.toPublicJWK());

                        ANCHOR2_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("a2")
                                .generate();
                        ANCHOR2_JWK_SET = new JWKSet(ANCHOR2_JWK.toPublicJWK());

                        LEAF_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("op1")
                                .generate();
                        LEAF_JWK_SET = new JWKSet(LEAF_JWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static final EntityID ANCHOR_ID = new EntityID("https://federation.com");


        private static final EntityID ANCHOR2_ID = new EntityID("https://federation2.com");


        private static final EntityID LEAF_ID = new EntityID("https://c2id.com");


        private static EntityConfigurationBuilder mockEC(final EntityID entityID) {

                return new EntityConfigurationBuilder(entityID);
        }


        private static SubordinateStatementBuilder mockSS(final EntityID issuer,
                                                          final EntityID subject) {

                return new SubordinateStatementBuilder(issuer, subject);
        }


        private static final class EntityConfigurationBuilder {


                private final EntityID entityID;


                private List<EntityID> authorityHints;


                private boolean withFetchEndpoint;


                private RSAKey signingJWK;


                private JWKSet jwks;


                private EntityConfigurationBuilder(final EntityID entityID) {

                        this.entityID = entityID;
                }


                EntityConfigurationBuilder authorityHints(final EntityID... hints) {

                        this.authorityHints = Arrays.asList(hints);
                        return this;
                }


                EntityConfigurationBuilder fetchEndpoint() {

                        this.withFetchEndpoint = true;
                        return this;
                }


                EntityConfigurationBuilder signingJWK(final RSAKey signingJWK) {

                        this.signingJWK = signingJWK;
                        return this;
                }


                EntityConfigurationBuilder jwks(final JWKSet jwks) {

                        this.jwks = jwks;
                        return this;
                }


                EntityConfiguration build() {

                        if (signingJWK == null || jwks == null) {
                                throw new IllegalStateException("signingJWK and jwks must be set");
                        }

                        long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                        EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                                entityID,
                                DateUtils.fromSecondsSinceEpoch(nowTS),
                                DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                                jwks.toPublicJWKSet());

                        if (withFetchEndpoint) {
                                FederationEntityMetadata metadata = new FederationEntityMetadata();
                                metadata.setFetchEndpointURI(URI.create(entityID.getValue() + "/api"));
                                claims.setMetadata(EntityType.FEDERATION_ENTITY, metadata.toJSONObject());
                        }

                        if (authorityHints != null) {
                                claims.setAuthorityHints(authorityHints);
                        }

                        try {
                                return EntityConfiguration.sign(claims, signingJWK);
                        } catch (JOSEException e) {
                                throw new RuntimeException(e);
                        }
                }
        }


        private static final class SubordinateStatementBuilder {


                private final EntityID issuer;


                private final EntityID subject;


                private RSAKey signingJWK;


                private JWKSet subjectJwks;


                private SubordinateStatementBuilder(final EntityID issuer, final EntityID subject) {

                        this.issuer = issuer;
                        this.subject = subject;
                }


                SubordinateStatementBuilder signedBy(final RSAKey signingJWK) {

                        this.signingJWK = signingJWK;
                        return this;
                }


                SubordinateStatementBuilder subjectJwks(final JWKSet subjectJwks) {

                        this.subjectJwks = subjectJwks;
                        return this;
                }


                SubordinateStatement build() {

                        if (signingJWK == null || subjectJwks == null) {
                                throw new IllegalStateException("signedBy and subjectJwks must be set");
                        }

                        long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                        SubordinateStatementClaimsSet claims = new SubordinateStatementClaimsSet(
                                new Issuer(issuer.getValue()),
                                new Subject(subject.getValue()),
                                DateUtils.fromSecondsSinceEpoch(nowTS),
                                DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                                subjectJwks.toPublicJWKSet());

                        try {
                                return SubordinateStatement.sign(claims, signingJWK);
                        } catch (JOSEException e) {
                                throw new RuntimeException(e);
                        }
                }
        }


        private static final class TrustChainRetrieverMock {


                private final TrustChainRetriever retriever;


                TrustChainRetrieverMock() {

                        retriever = mock(TrustChainRetriever.class);
                }


                TrustChainRetrieverMock retrieveReturns(final EntityID target,
                                                        final EntityType targetEntityType,
                                                        final TrustChainSet chains) {

                        Set<EntityType> targetEntityTypes = targetEntityType != null ?
                                Collections.singleton(targetEntityType) :
                                null;
                        try {
                                doReturn(chains).when(retriever).retrieve(eq(target), eq(targetEntityTypes), notNull());
                        } catch (UnsupportedEntityTypeException e) {
                                throw new RuntimeException(e);
                        }
                        return this;
                }


                TrustChainRetriever create() {

                        return retriever;
                }
        }


        private static TrustChainSet createValidSingleTrustChainSet(final EntityID anchorID,
                                                                    final RSAKey anchorSigningJWK,
                                                                    final JWKSet anchorJwks) {

                EntityConfiguration anchorEC = mockEC(anchorID)
                        .fetchEndpoint()
                        .signingJWK(anchorSigningJWK)
                        .jwks(anchorJwks)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(anchorID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(anchorID, LEAF_ID)
                        .signedBy(anchorSigningJWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TrustChainSet chains = new TrustChainSet();
                try {
                        chains.add(new TrustChain(leafEC, Collections.singletonList(anchorAboutLeaf), anchorEC));
                } catch (InvalidTrustChainException e) {
                        throw new RuntimeException(e);
                }
                return chains;
        }


        private static TrustChainResolver createTestResolver(final Map<EntityID, JWKSet> anchors,
                                                             final TrustChainRetriever chainRetriever) {

                return new TrustChainResolver(
                        new FederationSettings.Builder(anchors).build(),
                        chainRetriever);
        }


        private static TrustChainResolver createTestResolver(final Set<EntityConfiguration> anchorECs,
                                                             final TrustChainRetriever chainRetriever) {

                return new TrustChainResolver(
                        new FederationSettings.Builder(anchorECs).build(),
                        chainRetriever);
        }


        @Test
        void resolveEcSetAnchors()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();
                Set<EntityConfiguration> anchorECs = Collections.singleton(anchorEC);

                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet(
                        ANCHOR_ID,
                        ANCHOR_JWK,
                        ANCHOR_JWK_SET);

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(anchorECs, chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);

                // Then
                verify(chainRetriever).initWithTrustAnchorEntityConfigurations(
                        eq(new HashSet<>(anchorECs)),
                        eq(TrustChainRetrieverSettings.DEFAULT));
                verify(chainRetriever).retrieve(eq(LEAF_ID), isNull(Set.class), notNull());

                assertEquals(1, resolvedChains.size());
                assertEquals(ANCHOR_ID, resolvedChains.getShortest().getTrustAnchorEntityID());
        }


        @Test
        void resolveMultipleConfiguredAnchors()
                throws Exception {

                // Given — chain ends at ANCHOR2_ID; both anchors configured in JWK map
                Map<EntityID, JWKSet> anchors = new HashMap<>();
                anchors.put(ANCHOR_ID, ANCHOR_JWK_SET);
                anchors.put(ANCHOR2_ID, ANCHOR2_JWK_SET);

                Set<EntityID> expectedAnchorIDs = new HashSet<>(anchors.keySet());

                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet(
                        ANCHOR2_ID,
                        ANCHOR2_JWK,
                        ANCHOR2_JWK_SET);

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(anchors, chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);

                // Then
                verify(chainRetriever).initWithTrustAnchorEntityIDs(
                        eq(expectedAnchorIDs),
                        eq(TrustChainRetrieverSettings.DEFAULT));
                verify(chainRetriever).retrieve(eq(LEAF_ID), isNull(Set.class), notNull());

                assertEquals(1, resolvedChains.size());
                assertEquals(ANCHOR2_ID, resolvedChains.getShortest().getTrustAnchorEntityID());
        }


        @Test
        void resolveTargetIsTrustAnchorEcSet()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                Set<EntityConfiguration> anchorECs = Collections.singleton(anchorEC);
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock().create();
                TrustChainResolver resolverUnderTest = createTestResolver(anchorECs, chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(ANCHOR_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Target is trust anchor", e.getMessage());
                }

                verify(chainRetriever, never()).retrieve(any(EntityID.class), isNull(Set.class), isNull());
        }


        @Test
        void resolveNoTrustAnchorJWKEcFallback()
                throws Exception {

                // Given — EC-set anchors only (no JWK map); verification uses JWK from anchor
                // EC
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                Set<EntityConfiguration> anchorECs = Collections.singleton(anchorEC);

                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet(
                        ANCHOR_ID,
                        ANCHOR_JWK,
                        ANCHOR_JWK_SET);

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(anchorECs, chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);

                // Then
                assertEquals(1, resolvedChains.size());
                assertEquals(chainsFromRetriever.getShortest().getSubordinateStatements().get(0),
                             resolvedChains.getShortest().getSubordinateStatements().get(0));
        }
}
