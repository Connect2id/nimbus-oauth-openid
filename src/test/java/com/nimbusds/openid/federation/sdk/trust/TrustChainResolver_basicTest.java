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
import com.nimbusds.jose.JWSAlgorithm;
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
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;


class TrustChainResolver_basicTest {


        private static final RSAKey ANCHOR_JWK;


        private static final JWKSet ANCHOR_JWK_SET;


        private static final RSAKey WRONG_ANCHOR_JWK;


        private static final JWKSet WRONG_ANCHOR_JWK_SET;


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
                        WRONG_ANCHOR_JWK_SET = new JWKSet(WRONG_ANCHOR_JWK.toPublicJWK());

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


        private static final EntityID OTHER_ANCHOR_ID = new EntityID("https://federation2.com");


        private static final EntityID LEAF_ID = new EntityID("https://c2id.com");


        private static final EntityType LEAF_ENTITY_TYPE = EntityType.OPENID_PROVIDER;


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


                private Date iat;


                private Date exp;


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


                SubordinateStatementBuilder validity(final Date iat, final Date exp) {

                        this.iat = iat;
                        this.exp = exp;
                        return this;
                }


                SubordinateStatement build() {

                        if (signingJWK == null || subjectJwks == null) {
                                throw new IllegalStateException("signedBy and subjectJwks must be set");
                        }

                        long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                        Date statementIat = iat != null ? iat : DateUtils.fromSecondsSinceEpoch(nowTS);
                        Date statementExp = exp != null ? exp : DateUtils.fromSecondsSinceEpoch(nowTS + 3600);

                        SubordinateStatementClaimsSet claims = new SubordinateStatementClaimsSet(
                                new Issuer(issuer.getValue()),
                                new Subject(subject.getValue()),
                                statementIat,
                                statementExp,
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


                TrustChainRetrieverMock retrieveReturnsWithExceptions(
                        final EntityID target,
                        final EntityType targetEntityType,
                        final TrustChainSet chains,
                        final List<Throwable> exceptions) {

                        Set<EntityType> targetEntityTypes = targetEntityType != null ?
                                Collections.singleton(targetEntityType) :
                                null;
                        try {
                                doAnswer(invocation->{
                                        @SuppressWarnings("unchecked")
                                        Consumer<Throwable> exceptionConsumer = invocation.getArgument(2);

                                        exceptions.forEach(exceptionConsumer);

                                        return chains;
                                }).when(retriever).retrieve(
                                        eq(target),
                                        eq(targetEntityTypes),
                                        notNull()
                                );
                        } catch (UnsupportedEntityTypeException e) {
                                throw new RuntimeException(e);
                        }

                        return this;
                }


                TrustChainRetrieverMock retrieveThrows(final EntityID target,
                                                       final EntityType targetEntityType,
                                                       final UnsupportedEntityTypeException exception) {

                        Set<EntityType> targetEntityTypes = targetEntityType != null ?
                                Collections.singleton(targetEntityType) :
                                null;
                        try {
                                doThrow(exception).when(retriever).retrieve(eq(target), eq(targetEntityTypes), notNull());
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


        private static TrustChainSet createValidSingleTrustChainSet() {

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(ANCHOR_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                return singleChainSet(leafEC, anchorAboutLeaf, anchorEC);
        }


        private static TrustChainSet singleChainSet(final EntityConfiguration leafEC,
                                                    final SubordinateStatement anchorAboutLeaf,
                                                    final EntityConfiguration anchorEC) {

                TrustChainSet chains = new TrustChainSet();
                try {
                        chains.add(new TrustChain(leafEC, Collections.singletonList(anchorAboutLeaf), anchorEC));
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
        void resolveDisallowedJWSAlgorithm()
                throws Exception {

                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = new TrustChainResolver(
                        new FederationSettings.Builder(
                                Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET))
                                .permittedJWSAlgs(Collections.singletonList(JWSAlgorithm.ES256))
                                .build(),
                        chainRetriever);

                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertTrue(e.getMessage().contains("JWS algorithm not permitted"));
                        assertEquals(1, e.getCauses().size());
                }
        }


        @Test
        void resolveByEntityIDOneStep()
                throws Exception {

                // Given
                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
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
                assertEquals(1, chain.getSubordinateStatements().size());
        }


        @Test
        void resolveByEntityConfigurationOneStep()
                throws Exception {

                // Given
                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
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
                assertEquals(1, chain.getSubordinateStatements().size());
        }


        @Test
        void resolveForwardsEntityType()
                throws Exception {

                // Given
                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, LEAF_ENTITY_TYPE, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, LEAF_ENTITY_TYPE);

                // Then
                verify(chainRetriever).retrieve(eq(LEAF_ID), eq(Collections.singleton(LEAF_ENTITY_TYPE)), notNull());
                assertEquals(1, resolvedChains.size());
        }


        @Test
        void resolveForwardsEntityTypes()
                throws Exception {

                // Given
                Set<EntityType> targetEntityTypes = new LinkedHashSet<>(Arrays.asList(
                        LEAF_ENTITY_TYPE,
                        EntityType.OPENID_RELYING_PARTY));
                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
                TrustChainRetriever chainRetriever = mock(TrustChainRetriever.class);
                try {
                        doReturn(chainsFromRetriever).when(chainRetriever).retrieve(
                                eq(LEAF_ID),
                                eq(targetEntityTypes),
                                notNull());
                } catch (UnsupportedEntityTypeException e) {
                        throw new RuntimeException(e);
                }

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When
                TrustChainSet resolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, targetEntityTypes);

                // Then
                verify(chainRetriever).retrieve(eq(LEAF_ID), eq(targetEntityTypes), notNull());
                assertEquals(1, resolvedChains.size());
        }


        @Test
        void resolveUnsupportedEntityType()
                throws Exception {

                // Given
                UnsupportedEntityTypeException unsupportedEntityType = new UnsupportedEntityTypeException(
                        "Entity " + LEAF_ID + " is not " + LEAF_ENTITY_TYPE.getValue());
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveThrows(LEAF_ID, LEAF_ENTITY_TYPE, unsupportedEntityType)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, LEAF_ENTITY_TYPE);
                        fail();
                } catch (UnsupportedEntityTypeException e) {
                        assertEquals(unsupportedEntityType.getMessage(), e.getMessage());
                }

                verify(chainRetriever).retrieve(eq(LEAF_ID), eq(Collections.singleton(LEAF_ENTITY_TYPE)), notNull());
        }


        @Test
        void resolveTargetIsTrustAnchor()
                throws Exception {

                // Given
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock().create();
                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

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
        void resolveEmptyFetchNoExceptions()
                throws Exception {

                // Given
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, new TrustChainSet())
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("No trust chain leading up to a trust anchor", e.getMessage());
                        assertTrue(e.getCauses().isEmpty());
                }
        }


        @Test
        void resolveEmptyFetchSingleException()
                throws Exception {

                // Given
                ResolveException exception = new ResolveException("Fetch failed");
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturnsWithExceptions(LEAF_ID, null, new TrustChainSet(), Collections.singletonList(exception))
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Couldn't resolve trust chain: Fetch failed", e.getMessage());
                        assertEquals(1, e.getCauses().size());
                }
        }


        @Test
        void resolveEmptyFetchMultipleExceptions()
                throws Exception {

                // Given
                List<Throwable> exceptions = new LinkedList<>();
                exceptions.add(new ResolveException("First cause"));
                exceptions.add(new ResolveException("Second cause"));

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturnsWithExceptions(LEAF_ID, null, new TrustChainSet(), exceptions)
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Couldn't resolve trust chain due to multiple causes", e.getMessage());
                        assertEquals(2, e.getCauses().size());
                }
        }


        @Test
        void resolveChainOutsideValidityWindow()
                throws Exception {

                // Given
                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date expiredIat = DateUtils.fromSecondsSinceEpoch(nowTS - 7200);
                Date expiredExp = DateUtils.fromSecondsSinceEpoch(nowTS - 3600);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement expiredAnchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(ANCHOR_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .validity(expiredIat, expiredExp)
                        .build();

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null,
                                         singleChainSet(leafEC, expiredAnchorAboutLeaf, anchorEC))
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Couldn't resolve trust chain: Trust chain is not within its validity window",
                                e.getMessage());
                        assertEquals(1, e.getCauses().size());
                }
        }


        @Test
        void resolveNoTrustAnchorJWK()
                throws Exception {

                // Given — resolver configured with ANCHOR_ID only; chain ends at OTHER_ANCHOR_ID
                EntityConfiguration otherAnchorEC = mockEC(OTHER_ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(WRONG_ANCHOR_JWK)
                        .jwks(WRONG_ANCHOR_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(OTHER_ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement otherAnchorAboutLeaf = mockSS(OTHER_ANCHOR_ID, LEAF_ID)
                        .signedBy(WRONG_ANCHOR_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null,
                                         singleChainSet(leafEC, otherAnchorAboutLeaf, otherAnchorEC))
                        .create();

                TrustChainResolver resolverUnderTest = createTestResolver(chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Couldn't resolve trust chain: No trust anchor JWK set available for "
                                        + OTHER_ANCHOR_ID,
                                e.getMessage());
                        assertEquals(1, e.getCauses().size());
                }
        }


        @Test
        void resolveSignatureVerificationFailed()
                throws Exception {

                // Given — chain signed with ANCHOR_JWK; resolver configured with a different
                // anchor key
                TrustChainSet chainsFromRetriever = createValidSingleTrustChainSet();
                TrustChainRetriever chainRetriever = new TrustChainRetrieverMock()
                        .retrieveReturns(LEAF_ID, null, chainsFromRetriever)
                        .create();

                TrustChainResolver resolverUnderTest = new TrustChainResolver(
                        new FederationSettings.Builder(
                                Collections.singletonMap(ANCHOR_ID, WRONG_ANCHOR_JWK_SET)).build(),
                        chainRetriever);

                // When / Then
                try {
                        resolverUnderTest.resolveTrustChains(LEAF_ID, (EntityType) null);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Couldn't resolve trust chain: Illegal trust chain: Invalid subordinate statement from https://federation.com: JWT rejected: Another JOSE algorithm expected, or no matching key(s) found", e.getMessage());
                        assertEquals(1, e.getCauses().size());
                }
        }
}
