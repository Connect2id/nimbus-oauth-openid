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
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.Mockito.*;


class TrustChainResolver_withIntermediateTest {


        private static final RSAKey ANCHOR_JWK;


        private static final JWKSet ANCHOR_JWK_SET;


        private static final RSAKey WRONG_ANCHOR_JWK;


        private static final RSAKey INTERMEDIATE_JWK;


        private static final JWKSet INTERMEDIATE_JWK_SET;


        private static final RSAKey INTERMEDIATE2_JWK;


        private static final JWKSet INTERMEDIATE2_JWK_SET;


        private static final RSAKey LEAF_JWK;


        private static final JWKSet LEAF_JWK_SET;


        static {
                try {
                        ANCHOR_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("a1")
                                .generate();
                        ANCHOR_JWK_SET = new JWKSet(ANCHOR_JWK.toPublicJWK());

                        WRONG_ANCHOR_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("a2")
                                .generate();

                        INTERMEDIATE_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("i1")
                                .generate();
                        INTERMEDIATE_JWK_SET = new JWKSet(INTERMEDIATE_JWK.toPublicJWK());

                        INTERMEDIATE2_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("i2")
                                .generate();
                        INTERMEDIATE2_JWK_SET = new JWKSet(INTERMEDIATE2_JWK.toPublicJWK());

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


        private static final EntityID INTERMEDIATE_ID = new EntityID("https://intermediate.com");


        private static final EntityID INTERMEDIATE2_ID = new EntityID("https://intermediate2.com");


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


                TrustChainRetrieverMock retrieveReturns(final EntityConfiguration target,
                                                        final TrustChainSet chains) {

                        doReturn(chains).when(retriever).retrieve(eq(target), notNull());
                        return this;
                }


                TrustChainRetriever create() {
                        return retriever;
                }
        }


        private static TrustChainSet createValidTwoStepTrustChainSet() {

                return createValidTwoStepTrustChainSet(
                        INTERMEDIATE_ID,
                        INTERMEDIATE_JWK,
                        INTERMEDIATE_JWK_SET);
        }


        private static TrustChainSet createValidTwoStepTrustChainSet(final EntityID intermediateID,
                                                                     final RSAKey intermediateSigningJWK,
                                                                     final JWKSet intermediateJwks) {

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(intermediateID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement intermediateAboutLeaf = mockSS(intermediateID, LEAF_ID)
                        .signedBy(intermediateSigningJWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutIntermediate = mockSS(ANCHOR_ID, intermediateID)
                        .signedBy(ANCHOR_JWK)
                        .subjectJwks(intermediateJwks)
                        .build();

                return twoStepChainSet(leafEC, intermediateAboutLeaf, anchorAboutIntermediate, anchorEC);
        }


        private static TrustChainSet twoStepChainSet(final EntityConfiguration leafEC,
                                                     final SubordinateStatement intermediateAboutLeaf,
                                                     final SubordinateStatement anchorAboutIntermediate,
                                                     final EntityConfiguration anchorEC) {

                TrustChainSet chains = new TrustChainSet();
                try {
                        chains.add(new TrustChain(
                                leafEC,
                                Arrays.asList(intermediateAboutLeaf, anchorAboutIntermediate),
                                anchorEC));
                } catch (InvalidTrustChainException e) {
                        throw new RuntimeException(e);
                }
                return chains;
        }


        private static TrustChainResolver createTestResolver(final TrustChainRetriever chainRetriever) {

                return new TrustChainResolver(
                        new FederationSettings.Builder(
                                Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET)).build(),
                        chainRetriever);
        }


        @Test
        void resolveByEntityIDTwoSteps()
                throws Exception {

                // Given
                TrustChainSet chainsFromRetriever = createValidTwoStepTrustChainSet();
                TrustChain expectedChain = chainsFromRetriever.getShortest();
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);

                // Then
                verify(chainRetriever).initWithTrustAnchorEntityIDs(
                        eq(Collections.singleton(ANCHOR_ID)),
                        eq(TrustChainRetrieverSettings.DEFAULT));
                verify(chainRetriever).retrieve(eq(LEAF_ID), isNull(Set.class), notNull());

                assertEquals(1, resolvedChains.size());

                TrustChain chain = resolvedChains.getShortest();
                assertEquals(expectedChain.getSubjectEntityConfiguration(), chain.getSubjectEntityConfiguration());
                assertEquals(expectedChain.getSubordinateStatements().get(0), chain.getSubordinateStatements().get(0));
                assertEquals(expectedChain.getSubordinateStatements().get(1), chain.getSubordinateStatements().get(1));
                assertEquals(2, chain.getSubordinateStatements().size());
        }


        @Test
        void resolveByEntityConfigurationTwoSteps()
                throws Exception {

                // Given
                TrustChainSet chainsFromRetriever = createValidTwoStepTrustChainSet();
                EntityConfiguration leafEC = chainsFromRetriever.getShortest().getSubjectEntityConfiguration();
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(leafEC, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(leafEC);

                // Then
                verify(chainRetriever).initWithTrustAnchorEntityIDs(
                        eq(Collections.singleton(ANCHOR_ID)),
                        eq(TrustChainRetrieverSettings.DEFAULT));
                verify(chainRetriever).retrieve(eq(leafEC), notNull());

                assertEquals(1, resolvedChains.size());

                TrustChain chain = resolvedChains.getShortest();
                assertEquals(leafEC, chain.getSubjectEntityConfiguration());
                assertEquals(
                        chainsFromRetriever.getShortest().getSubordinateStatements().get(0),
                        chain.getSubordinateStatements().get(0));
                assertEquals(
                        chainsFromRetriever.getShortest().getSubordinateStatements().get(1),
                        chain.getSubordinateStatements().get(1));
                assertEquals(2, chain.getSubordinateStatements().size());
        }


        @Test
        void resolveTwoVerifiedChains()
                throws Exception {

                // Given
                TrustChainSet chainsFromRetriever = new TrustChainSet();
                chainsFromRetriever.add(createValidTwoStepTrustChainSet().getShortest());
                chainsFromRetriever.add(createValidTwoStepTrustChainSet(
                        INTERMEDIATE2_ID,
                        INTERMEDIATE2_JWK,
                        INTERMEDIATE2_JWK_SET).getShortest());

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);

                // Then
                assertEquals(2, resolvedChains.size());
        }


        @Test
        void resolveTwoChainsOneFailsVerification()
                throws Exception {

                // Given — second chain: anchor SS signed with wrong key
                TrustChainSet validChain = createValidTwoStepTrustChainSet();
                EntityConfiguration leafEC = validChain.getShortest().getSubjectEntityConfiguration();
                EntityConfiguration anchorEC = validChain.getShortest().getTrustAnchorConfiguration();

                SubordinateStatement badAnchorAboutIntermediate = mockSS(ANCHOR_ID, INTERMEDIATE2_ID)
                        .signedBy(WRONG_ANCHOR_JWK)
                        .subjectJwks(INTERMEDIATE2_JWK_SET)
                        .build();

                SubordinateStatement intermediate2AboutLeaf = mockSS(INTERMEDIATE2_ID, LEAF_ID)
                        .signedBy(INTERMEDIATE2_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TrustChainSet chainsFromRetriever = new TrustChainSet();
                chainsFromRetriever.add(validChain.getShortest());
                chainsFromRetriever.add(twoStepChainSet(
                        leafEC,
                        intermediate2AboutLeaf,
                        badAnchorAboutIntermediate,
                        anchorEC).getShortest());

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);

                // Then
                assertEquals(1, resolvedChains.size());
        }


        @Test
        void resolveTwoChainsAllFailVerification()
                throws Exception {

                // Given — both chains: anchor SS signed with wrong key
                TrustChainSet validChain = createValidTwoStepTrustChainSet();
                EntityConfiguration leafEC = validChain.getShortest().getSubjectEntityConfiguration();
                EntityConfiguration anchorEC = validChain.getShortest().getTrustAnchorConfiguration();

                SubordinateStatement badAnchorAboutIntermediate1 = mockSS(ANCHOR_ID, INTERMEDIATE_ID)
                        .signedBy(WRONG_ANCHOR_JWK)
                        .subjectJwks(INTERMEDIATE_JWK_SET)
                        .build();

                SubordinateStatement badAnchorAboutIntermediate2 = mockSS(ANCHOR_ID, INTERMEDIATE2_ID)
                        .signedBy(WRONG_ANCHOR_JWK)
                        .subjectJwks(INTERMEDIATE2_JWK_SET)
                        .build();

                TrustChainSet chainsFromRetriever = new TrustChainSet();

                chainsFromRetriever.add(twoStepChainSet(
                        leafEC,
                        validChain.getShortest().getSubordinateStatements().get(0),
                        badAnchorAboutIntermediate1,
                        anchorEC).getShortest());

                chainsFromRetriever.add(twoStepChainSet(
                        leafEC,
                        mockSS(INTERMEDIATE2_ID, LEAF_ID)
                                .signedBy(INTERMEDIATE2_JWK)
                                .subjectJwks(LEAF_JWK_SET)
                                .build(),
                        badAnchorAboutIntermediate2,
                        anchorEC).getShortest());

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Couldn't resolve a trust chain due to multiple causes", e.getMessage());
                }
        }
}
