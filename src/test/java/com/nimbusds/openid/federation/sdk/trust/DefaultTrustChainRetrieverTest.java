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
import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.oauth2.sdk.util.cache.Cache;
import com.nimbusds.oauth2.sdk.util.store.Store;
import com.nimbusds.openid.federation.sdk.entities.*;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;

import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;


class DefaultTrustChainRetrieverTest {


        private static final RSAKey TA_JWK;


        private static final JWKSet TA_JWK_SET;


        private static final RSAKey INT_JWK;


        private static final JWKSet INT_JWK_SET;


        private static final RSAKey LEAF_JWK;


        private static final JWKSet LEAF_JWK_SET;


        static final EntityType AI_AGENT_TYPE = new EntityType("ai_agent");


        static {
                try {
                        TA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        TA_JWK_SET = new JWKSet(TA_JWK.toPublicJWK());

                        INT_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        INT_JWK_SET = new JWKSet(INT_JWK.toPublicJWK());

                        LEAF_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        LEAF_JWK_SET = new JWKSet(LEAF_JWK.toPublicJWK());

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static final EntityID LEAF_ID = new EntityID("https://leaf.example.com");


        private static final EntityID INT_ID = new EntityID("https://int.example.com");


        private static final EntityID A_ID = new EntityID("https://a.example.com");


        private static final EntityID B_ID = new EntityID("https://b.example.com");


        private static final EntityID ANCHOR_ID = new EntityID("https://anchor.example.com");


        private static final EntityID OTHER_ANCHOR_ID = new EntityID("https://other-anchor.example.com");


        private static final TrustChainRetrieverSettings STOP_ON_NO_MATCHING_TA_HINTS = new TrustChainRetrieverSettings.Builder()
                .stopOnNoMatchingTrustAnchorHints(true)
                .build();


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


                private List<EntityID> trustAnchorHints;


                private boolean withFetchEndpoint;


                private EntityType entityTypeMetadata;


                private RSAKey signingJWK = LEAF_JWK;


                private JWKSet jwks = LEAF_JWK_SET;


                private Date iat;


                private Date exp;


                private EntityConfigurationBuilder(final EntityID entityID) {

                        this.entityID = entityID;
                }


                EntityConfigurationBuilder authorityHints(final EntityID... hints) {

                        this.authorityHints = Arrays.asList(hints);
                        return this;
                }


                EntityConfigurationBuilder trustAnchorHints(final EntityID... hints) {

                        this.trustAnchorHints = Arrays.asList(hints);
                        return this;
                }


                EntityConfigurationBuilder fetchEndpoint() {

                        this.withFetchEndpoint = true;
                        return this;
                }


                EntityConfigurationBuilder entityType(final EntityType entityType) {

                        this.entityTypeMetadata = entityType;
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


                EntityConfigurationBuilder validity(final Date iat, final Date exp) {

                        this.iat = iat;
                        this.exp = exp;
                        return this;
                }


                EntityConfiguration build() {

                        long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                        Date ecIat = iat != null ? iat : DateUtils.fromSecondsSinceEpoch(nowTS);
                        Date ecExp = exp != null ? exp : DateUtils.fromSecondsSinceEpoch(nowTS + 60);
                        EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                                entityID,
                                ecIat,
                                ecExp,
                                jwks.toPublicJWKSet());

                        if (withFetchEndpoint) {
                                FederationEntityMetadata metadata = new FederationEntityMetadata();
                                metadata.setFetchEndpointURI(URI.create(entityID.getValue() + "/fetch"));
                                claims.setMetadata(EntityType.FEDERATION_ENTITY, metadata.toJSONObject());
                        }

                        if (authorityHints != null) {
                                claims.setAuthorityHints(authorityHints);
                        }

                        if (trustAnchorHints != null) {
                                claims.setTrustAnchorHints(trustAnchorHints);
                        }

                        if (entityTypeMetadata != null) {
                                JSONObject metadata = new JSONObject();
                                metadata.put("llm", "frontier-1.0");
                                claims.setMetadata(entityTypeMetadata, metadata);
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


                private RSAKey signingJWK = LEAF_JWK;


                private JWKSet subjectJwks = TA_JWK_SET;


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

                        long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                        Date statementIat = iat != null ? iat : DateUtils.fromSecondsSinceEpoch(nowTS);
                        Date statementExp = exp != null ? exp : DateUtils.fromSecondsSinceEpoch(nowTS + 60);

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


        private static URI fetchEndpointURI(final EntityID entityID) {

                return URI.create(entityID.getValue() + "/fetch");
        }


        private static DefaultTrustChainRetriever newTrustChainRetriever(
                final EntityStatementRetriever retriever) {

                return new DefaultTrustChainRetriever(retriever, retriever);
        }


        private static DefaultTrustChainRetriever newTrustChainRetriever(
                final EntityStatementRetriever retriever,
                final Cache<EntityID, EntityConfiguration> entityConfigurationCache,
                final Cache<Pair<Issuer, Subject>, SubordinateStatement> subordinateStatementCache) {

                return newTrustChainRetriever(retriever, entityConfigurationCache, subordinateStatementCache, null);
        }


        private static DefaultTrustChainRetriever newTrustChainRetriever(
                final EntityStatementRetriever retriever,
                final Cache<EntityID, EntityConfiguration> entityConfigurationCache,
                final Cache<Pair<Issuer, Subject>, SubordinateStatement> subordinateStatementCache,
                final Store<EntityID, URI> fetchEndpointStore) {

                return new DefaultTrustChainRetriever(
                        new CachingEntityConfigurationRetriever(retriever, entityConfigurationCache),
                        new CachingSubordinateStatementRetriever(retriever, subordinateStatementCache, fetchEndpointStore));
        }


        private static final class EntityStatementRetrieverMock {


                private final EntityStatementRetriever retriever;


                EntityStatementRetrieverMock() {

                        retriever = mock(EntityStatementRetriever.class);

                        try {
                                doAnswer(EntityStatementRetrieverMock::unknownEntityConfiguration)
                                        .when(retriever)
                                        .fetchEntityConfiguration(any(EntityID.class));
                                doAnswer(EntityStatementRetrieverMock::unknownSubordinateStatement)
                                        .when(retriever)
                                        .fetchSubordinateStatement(any(EntityID.class), any(Supplier.class), any(EntityID.class));
                        } catch (IOException e) {
                                throw new RuntimeException(e);
                        }
                }


                EntityStatementRetrieverMock putEC(final EntityConfiguration ec) {

                        EntityID entityID = ec.getClaimsSet().getSubjectEntityID();
                        try {
                                doReturn(ec).when(retriever).fetchEntityConfiguration(entityID);
                        } catch (IOException e) {
                                throw new RuntimeException(e);
                        }
                        return this;
                }


                EntityStatementRetrieverMock putSS(final EntityID authority,
                                                   final SubordinateStatement ss) {

                        EntityID subject = new EntityID(ss.getClaimsSet().getSubject().getValue());
                        try {
                                doReturn(ss).when(retriever)
                                            .fetchSubordinateStatement(eq(authority), any(Supplier.class), eq(subject));
                        } catch (IOException e) {
                                throw new RuntimeException(e);
                        }
                        return this;
                }


                EntityStatementRetriever create() {

                        return retriever;
                }


                private static EntityConfiguration unknownEntityConfiguration(final InvocationOnMock invocation)
                        throws Throwable {

                        throw new IOException("Unknown entity: " + invocation.getArgument(0));
                }


                private static SubordinateStatement unknownSubordinateStatement(final InvocationOnMock invocation)
                        throws Throwable {

                        @SuppressWarnings("unchecked")
                        Supplier<URI> fetchEndpointResolver = invocation.getArgument(1);
                        URI fetchEndpoint = fetchEndpointResolver.get();
                        EntityID subject = invocation.getArgument(2);
                        throw new IOException(
                                "No subordinate statement at " + fetchEndpoint + " about " + subject);
                }
        }


        private static final class TestCache<K, V> implements Cache<K, V> {


                private static final class Entry<V> {


                        private final V value;


                        private final Date instantExp;


                        private Entry(final V value, final Date instantExp) {
                                this.value = value;
                                this.instantExp = instantExp;
                        }
                }


                private final Map<K, Entry<V>> entries = new HashMap<>();


                @Override
                public V get(final K key) {
                        Entry<V> entry = entries.get(key);
                        if (entry == null) {
                                return null;
                        }
                        if (new Date().after(entry.instantExp)) {
                                return null;
                        }
                        return entry.value;
                }


                @Override
                public void put(final K key, final V value, final Date instantExp) {
                        entries.put(key, new Entry<>(value, instantExp));
                }
        }


        private static final class TestStore<K, V> implements Store<K, V> {


                private final Map<K, V> entries = new HashMap<>();


                @Override
                public V get(final K key) {
                        return entries.get(key);
                }


                @Override
                public void put(final K key, final V value) {
                        entries.put(key, value);
                }
        }


        private static Date validInstantExp() {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                return DateUtils.fromSecondsSinceEpoch(nowTS + 60);
        }


        private static Date expiredInstantExp() {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                return DateUtils.fromSecondsSinceEpoch(nowTS - 60);
        }


        private static Pair<Issuer, Subject> subordinateStatementCacheKey(final EntityID issuer,
                                                                          final EntityID subject) {

                return new Pair<>(new Issuer(issuer.getValue()), new Subject(subject.getValue()));
        }


        @Test
        void initWithTrustAnchorRetrieveByEntityID()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, throwable->fail());

                // Then
                assertEquals(1, trustChainSet.size());

                TrustChain trustChain = trustChainSet.getShortest();
                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(1, trustChain.getSubordinateStatements().size());
                assertEquals(anchorAboutLeaf, trustChain.getSubordinateStatements().get(0));
                assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
        }


        @Test
        void initWithTrustAnchorRetrieveByEntityIDOneIntermediate()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration intEC = mockEC(INT_ID)
                        .authorityHints(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(INT_JWK)
                        .jwks(INT_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(INT_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement intAboutLeaf = mockSS(INT_ID, LEAF_ID)
                        .signedBy(INT_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutInt = mockSS(ANCHOR_ID, INT_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(INT_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(intEC)
                        .putEC(leafEC)
                        .putSS(INT_ID, intAboutLeaf)
                        .putSS(ANCHOR_ID, anchorAboutInt)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, throwable->fail());

                // Then
                assertEquals(1, trustChainSet.size());

                TrustChain trustChain = trustChainSet.getShortest();
                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(2, trustChain.getSubordinateStatements().size());
                assertEquals(intAboutLeaf, trustChain.getSubordinateStatements().get(0));
                assertEquals(anchorAboutInt, trustChain.getSubordinateStatements().get(1));
                assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
        }


        @Test
        void initWithTrustAnchorRetrieveByEntityConfiguration() {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                TrustChainSet trustChainSet = retriever.retrieve(leafEC, throwable->fail());

                // Then
                assertEquals(1, trustChainSet.size());

                TrustChain trustChain = trustChainSet.getShortest();
                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(1, trustChain.getSubordinateStatements().size());
                assertEquals(anchorAboutLeaf, trustChain.getSubordinateStatements().get(0));
                assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());
        }


        @Test
        void initWithTrustAnchorRetrieveByEntityIDLeafECNotReachable()
                throws Exception {

                // Given
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, accumulatedExceptions::add);

                // Then
                assertTrue(trustChainSet.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Unknown entity: " + LEAF_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void initWithTrustAnchorRetrieveByEntityIDLeafECReturns404()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, accumulatedExceptions::add);

                // Then
                assertTrue(trustChainSet.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Unknown entity: " + LEAF_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void initWithTrustAnchorRetrieveByEntityIDTaECReturns404()
                throws Exception {

                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(leafEC)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, accumulatedExceptions::add);

                // Then
                assertTrue(trustChainSet.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Couldn't fetch entity configuration from " + ANCHOR_ID + ": Unknown entity: " + ANCHOR_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void initWithTrustAnchorEntityIDsCanOnlyBeCalledOnce() {

                // Given
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                try {
                        retriever.initWithTrustAnchorEntityIDs(Collections.singleton(OTHER_ANCHOR_ID),
                                                               TrustChainRetrieverSettings.DEFAULT);
                        fail();
                        // Then
                } catch (IllegalStateException e) {
                        assertEquals("The trust chain retriever is already initialized", e.getMessage());
                }
        }


        @Test
        void initWithTrustAnchorEntityConfigurationsCanOnlyBeCalledOnce() {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration otherAnchorEC = mockEC(OTHER_ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
                                                                  TrustChainRetrieverSettings.DEFAULT);

                try {
                        retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(otherAnchorEC),
                                                                          TrustChainRetrieverSettings.DEFAULT);
                        fail();
                        // Then
                } catch (IllegalStateException e) {
                        assertEquals("The trust chain retriever is already initialized", e.getMessage());
                }
        }


        @Test
        void initWithTrustAnchorEntityIDsThenInitWithTrustAnchorEntityConfigurationsRejected() {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                try {
                        retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
                                                                          TrustChainRetrieverSettings.DEFAULT);
                        fail();
                        // Then
                } catch (IllegalStateException e) {
                        assertEquals("The trust chain retriever is already initialized", e.getMessage());
                }
        }


        @Test
        void initWithTrustAnchorEntityConfigurationsThenInitWithTrustAnchorEntityIDsRejected() {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
                                                                  TrustChainRetrieverSettings.DEFAULT);

                try {
                        retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                               TrustChainRetrieverSettings.DEFAULT);
                        fail();
                        // Then
                } catch (IllegalStateException e) {
                        assertEquals("The trust chain retriever is already initialized", e.getMessage());
                }
        }


        @Test
        void retrieveByEntityIDNotInitialized()
                throws Exception {

                // Given
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                try {
                        retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null);
                        fail();
                        // Then
                } catch (IllegalStateException e) {
                        assertEquals("The trust chain retriever is not initialized", e.getMessage());
                }
        }


        @Test
        void retrieveByEntityConfigurationNotInitialized() {

                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                try {
                        retriever.retrieve(leafEC, null);
                        fail();
                        // Then
                } catch (IllegalStateException e) {
                        assertEquals("The trust chain retriever is not initialized", e.getMessage());
                }
        }


        @Test
        void constructorNullEntityConfigurationRetriever() {

                try {
                        new DefaultTrustChainRetriever(null, new DefaultEntityStatementRetriever());
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void constructorNullSubordinateStatementRetriever() {

                try {
                        new DefaultTrustChainRetriever(new DefaultEntityStatementRetriever(), null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void initWithTrustAnchorEntityIDsNullSettings() {

                // Given
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                try {
                        retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), null);
                        fail();
                        // Then
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void initWithTrustAnchorEntityConfigurationsNullSettings() {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                try {
                        retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC), null);
                        fail();
                        // Then
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void retrieveTargetEntityTypeNotSupported() {

                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(leafEC)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                try {
                        retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null);
                        fail();
                        // Then
                } catch (UnsupportedEntityTypeException e) {
                        assertEquals("Entity " + LEAF_ID + " is not " + AI_AGENT_TYPE.getValue(), e.getMessage());
                }
        }


        @Test
        void retrieveTargetEntityTypes_oneOfAlternativesSupported()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                Set<EntityType> targetEntityTypes = new LinkedHashSet<>(Arrays.asList(
                        EntityType.OPENID_PROVIDER,
                        AI_AGENT_TYPE));

                // When
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, targetEntityTypes, throwable->fail());

                // Then
                assertEquals(1, trustChainSet.size());
                assertEquals(leafEC, trustChainSet.getShortest().getSubjectEntityConfiguration());
        }


        @Test
        void retrieveTargetEntityTypes_noneOfAlternativesSupported() {

                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(leafEC)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                Set<EntityType> targetEntityTypes = new LinkedHashSet<>(Arrays.asList(
                        EntityType.OPENID_PROVIDER,
                        EntityType.OPENID_RELYING_PARTY));

                // When
                try {
                        retriever.retrieve(LEAF_ID, targetEntityTypes, null);
                        fail();
                        // Then
                } catch (UnsupportedEntityTypeException e) {
                        assertEquals("Entity " + LEAF_ID + " is not any of " + targetEntityTypes,
                                     e.getMessage());
                }
        }


        @Test
        void retrieveTargetHasNoAuthorityHints() {

                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChains = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertTrue(trustChains.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Entity " + LEAF_ID + " has no authority_hints", accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveSubordinateStatementNotWithinValidityWindow()
                throws Exception {

                // Given
                Date now = DateUtils.nowWithSecondsPrecision();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date futureIat = DateUtils.fromSecondsSinceEpoch(nowTS + 60);
                Date futureExp = DateUtils.fromSecondsSinceEpoch(nowTS + 120);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .validity(futureIat, futureExp)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, accumulatedExceptions::add);

                // Then
                assertTrue(trustChainSet.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Subordinate statement is not within its validity window: " + ANCHOR_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveEntityConfigurationNotWithinValidityWindowFutureIat()
                throws Exception {

                // Given
                Date now = DateUtils.nowWithSecondsPrecision();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date futureIat = DateUtils.fromSecondsSinceEpoch(nowTS + 60);
                Date futureExp = DateUtils.fromSecondsSinceEpoch(nowTS + 120);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .validity(futureIat, futureExp)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, accumulatedExceptions::add);

                // Then
                assertTrue(trustChainSet.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Entity configuration is not within its validity window: " + ANCHOR_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveSuppliedTargetEntityConfigurationNotWithinValidityWindow()
                throws Exception {

                // Given
                Date now = DateUtils.nowWithSecondsPrecision();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date futureIat = DateUtils.fromSecondsSinceEpoch(nowTS + 60);
                Date futureExp = DateUtils.fromSecondsSinceEpoch(nowTS + 120);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .validity(futureIat, futureExp)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChainSet = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertTrue(trustChainSet.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Entity configuration is not within its validity window: " + LEAF_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void initWithTrustAnchorRetrieveByEntityIDTaFetchEndpointReturns404()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChainSet = retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, accumulatedExceptions::add);

                // Then
                assertTrue(trustChainSet.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("No subordinate statement at " + ANCHOR_ID.getValue()
                                     + "/fetch about " + LEAF_ID,
                             accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void initWithTrustAnchorIllegalTrustAnchorsSet() {

                // Given
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                try {
                        retriever.initWithTrustAnchorEntityIDs(Collections.emptySet(),
                                                               TrustChainRetrieverSettings.DEFAULT);
                        fail();
                        // Then
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchors must not be empty", e.getMessage());
                }
        }


        @Test
        void initWithTrustAnchorECRetrieveByEntityConfigurationIllegalTrustAnchorsSet() {

                // Given
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());

                // When
                try {
                        retriever.initWithTrustAnchorEntityConfigurations(Collections.emptySet(),
                                                                          TrustChainRetrieverSettings.DEFAULT);
                        fail();
                        // Then
                } catch (IllegalArgumentException e) {
                        assertEquals("The trust anchor entity configurations must not be empty", e.getMessage());
                }
        }


        @Test
        void retrieveLoopSelfReference() {

                // leaf -> leaf
                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        new EntityStatementRetrieverMock().create());
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChains = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertTrue(trustChains.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Loop detected in authority_hints at " + LEAF_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveLoopDirectCycleNoAnchor() {

                // leaf -> A -> leaf (no anchor reachable)
                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(A_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityConfiguration aEC = mockEC(A_ID)
                        .authorityHints(LEAF_ID)
                        .fetchEndpoint()
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(aEC)
                        .putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChains = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertTrue(trustChains.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Loop detected in authority_hints at " + LEAF_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveLoopIntermediateCycleNoAnchor() {

                // leaf -> A -> B -> A (no anchor reachable)
                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(A_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityConfiguration aEC = mockEC(A_ID)
                        .authorityHints(B_ID)
                        .fetchEndpoint()
                        .build();

                EntityConfiguration bEC = mockEC(B_ID)
                        .authorityHints(A_ID)
                        .fetchEndpoint()
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(aEC)
                        .putEC(bEC)
                        .putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
                        .putSS(B_ID, mockSS(B_ID, A_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChains = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertTrue(trustChains.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Loop detected in authority_hints at " + A_ID, accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveLoopCycleWithValidExit() {

                // leaf -> A, A -> B + anchor, B -> A (loop), anchor terminates.
                // The looping B branch is dropped; the anchor branch yields one chain.
                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(A_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityConfiguration aEC = mockEC(A_ID)
                        .authorityHints(B_ID, ANCHOR_ID)
                        .fetchEndpoint()
                        .build();

                EntityConfiguration bEC = mockEC(B_ID)
                        .authorityHints(A_ID)
                        .fetchEndpoint()
                        .build();

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(aEC)
                        .putEC(bEC)
                        .putEC(anchorEC)
                        .putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
                        .putSS(B_ID, mockSS(B_ID, A_ID).build())
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChains = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertEquals(1, trustChains.size());

                TrustChain chain = trustChains.getShortest();
                assertEquals(leafEC, chain.getSubjectEntityConfiguration());
                assertEquals(2, chain.getSubordinateStatements().size());
                assertEquals(anchorEC, chain.getTrustAnchorConfiguration());

                // The looping branch must still have been reported
                boolean loopReported = false;
                for (Throwable t: accumulatedExceptions) {
                        if (("Loop detected in authority_hints at " + A_ID).equals(t.getMessage())) {
                                loopReported = true;
                                break;
                        }
                }
                assertTrue(loopReported, "Expected a reported loop at " + A_ID);
        }


        @Test
        void retrieveDiamondTopologyTwoChains() {

                // leaf -> A,B ; A -> anchor ; B -> anchor : two distinct chains.
                // Given
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(A_ID, B_ID)
                        .build();

                EntityConfiguration aEC = mockEC(A_ID)
                        .authorityHints(ANCHOR_ID)
                        .fetchEndpoint()
                        .build();

                EntityConfiguration bEC = mockEC(B_ID)
                        .authorityHints(ANCHOR_ID)
                        .fetchEndpoint()
                        .build();

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(aEC)
                        .putEC(bEC)
                        .putEC(anchorEC)
                        .putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
                        .putSS(B_ID, mockSS(B_ID, LEAF_ID).build())
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build())
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, B_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, throwable->fail());

                // Then
                assertEquals(2, trustChains.size());

                for (TrustChain chain: trustChains) {
                        assertEquals(leafEC, chain.getSubjectEntityConfiguration());
                        assertEquals(2, chain.getSubordinateStatements().size());
                        assertEquals(anchorEC, chain.getTrustAnchorConfiguration());
                }
        }

        // ------------------------------------------------------------------
        // initWithTrustAnchorEntityConfigurations (EC-init mode).
        // ------------------------------------------------------------------


        @Test
        void retrieveEcInitLeafToAnchorOneChain() {

                // leaf -> anchor, trust anchor provided as an entity configuration.
                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
                                                                  TrustChainRetrieverSettings.DEFAULT);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, throwable->fail());

                // Then
                assertEquals(1, trustChains.size());

                TrustChain chain = trustChains.getShortest();
                assertEquals(leafEC, chain.getSubjectEntityConfiguration());
                assertEquals(1, chain.getSubordinateStatements().size());
                assertEquals(anchorEC, chain.getTrustAnchorConfiguration());
        }


        @Test
        void retrieveEcInitAnchorECNotFetchableUsesProvidedEC() {

                // The provided trust anchor EC must be used without fetching it; only
                // the anchor's fetch endpoint (subordinate statement) is reachable.
                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
                        .create();
                // note: no putEC(anchorEC)

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
                                                                  TrustChainRetrieverSettings.DEFAULT);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, t->fail());

                // Then
                assertEquals(1, trustChains.size());
                assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
        }


        @Test
        void retrieveEcInitParityWithIdInit() {

                // Same topology, anchor fetchable: EC-init and ID-init must produce
                // the same chain.
                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever ecRetriever = newTrustChainRetriever(statementRetriever);
                ecRetriever.initWithTrustAnchorEntityConfigurations(Collections.singleton(anchorEC),
                                                                    TrustChainRetrieverSettings.DEFAULT);
                // When
                TrustChainSet ecChains = ecRetriever.retrieve(leafEC, null);

                DefaultTrustChainRetriever idRetriever = newTrustChainRetriever(statementRetriever);
                idRetriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                         TrustChainRetrieverSettings.DEFAULT);
                TrustChainSet idChains = idRetriever.retrieve(leafEC, null);

                // Then
                assertEquals(1, idChains.size());
                assertEquals(idChains.size(), ecChains.size());

                TrustChain ecChain = ecChains.getShortest();
                TrustChain idChain = idChains.getShortest();

                assertEquals(idChain.getSubjectEntityConfiguration(), ecChain.getSubjectEntityConfiguration());
                assertEquals(idChain.getSubordinateStatements(), ecChain.getSubordinateStatements());
                assertEquals(idChain.getTrustAnchorConfiguration(), ecChain.getTrustAnchorConfiguration());
        }

        // ------------------------------------------------------------------
        // trust_anchor_hints early abort (OpenID Federation 1.0, section
        // 3.1.2) - soft config, off by default.
        // ------------------------------------------------------------------


        @Test
        void retrieveTrustAnchorHintsDisabledByDefaultMismatchIgnored() {

                // Given
                // leaf declares trust_anchor_hints that exclude the configured anchor,
                // but the early-abort config is off (DEFAULT) so the chain resolves.
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .trustAnchorHints(OTHER_ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, throwable->fail());

                // Then
                assertEquals(1, trustChains.size());
                assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
        }


        @Test
        void retrieveTrustAnchorHintsEnabledTargetHintsExcludeAnchorAbortsEarly() {

                // Given
                // leaf's trust_anchor_hints exclude the configured anchor and the
                // config is on, so retrieval aborts at the target before any walk.
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .trustAnchorHints(OTHER_ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChains = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertTrue(trustChains.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Entity " + LEAF_ID + " trust_anchor_hints don't include a configured trust anchor", accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveTrustAnchorHintsEnabledTargetHintsIncludeAnchorResolves() {

                // Given
                // leaf's trust_anchor_hints include the configured anchor; resolves.
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .trustAnchorHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, t->fail());

                // Then
                assertEquals(1, trustChains.size());
                assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
        }


        @Test
        void retrieveTrustAnchorHintsEnabledTargetNoHintsResolves() {

                // Given
                // leaf has no trust_anchor_hints (optional claim absent); enabling the
                // config must not prune it.
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, t->fail());

                // Then
                assertEquals(1, trustChains.size());
        }


        @Test
        void retrieveTrustAnchorHintsEnabledIntermediateHintsExcludeAnchorPrunesBranch() {

                // Given
                // leaf -> A -> anchor, but intermediate A's trust_anchor_hints exclude
                // the configured anchor, so the branch is pruned at A.
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration aEC = mockEC(A_ID)
                        .authorityHints(ANCHOR_ID)
                        .fetchEndpoint()
                        .trustAnchorHints(OTHER_ANCHOR_ID)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(A_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(aEC)
                        .putEC(anchorEC)
                        .putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

                // When
                List<Throwable> accumulatedExceptions = new ArrayList<>();
                TrustChainSet trustChains = retriever.retrieve(leafEC, accumulatedExceptions::add);

                // Then
                assertTrue(trustChains.isEmpty());
                assertEquals(1, accumulatedExceptions.size());
                assertEquals("Aborting chain at " + A_ID + ": its trust_anchor_hints don't include a configured trust anchor", accumulatedExceptions.get(0).getMessage());
        }


        @Test
        void retrieveTrustAnchorHintsEnabledIntermediateHintsIncludeAnchorResolves() {

                // Given
                // leaf -> A -> anchor, intermediate A's trust_anchor_hints include the
                // configured anchor, so the chain resolves.
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration aEC = mockEC(A_ID)
                        .authorityHints(ANCHOR_ID)
                        .fetchEndpoint()
                        .trustAnchorHints(ANCHOR_ID)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(A_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(aEC)
                        .putEC(anchorEC)
                        .putSS(A_ID, mockSS(A_ID, LEAF_ID).build())
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, A_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, t->fail());

                // Then
                assertEquals(1, trustChains.size());

                TrustChain chain = trustChains.getShortest();
                assertEquals(2, chain.getSubordinateStatements().size());
                assertEquals(anchorEC, chain.getTrustAnchorConfiguration());
        }


        @Test
        void retrieveTrustAnchorHintsEnabledConfiguredAnchorWithHintsNotPruned() {

                // Given
                // Contrived: the configured anchor itself carries trust_anchor_hints
                // that exclude itself. As a configured anchor it must never be pruned.
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .trustAnchorHints(OTHER_ANCHOR_ID)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putSS(ANCHOR_ID, mockSS(ANCHOR_ID, LEAF_ID).build())
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID), STOP_ON_NO_MATCHING_TA_HINTS);

                // When
                TrustChainSet trustChains = retriever.retrieve(leafEC, t->fail());

                // Then
                assertEquals(1, trustChains.size());
                assertEquals(anchorEC, trustChains.getShortest().getTrustAnchorConfiguration());
        }


        @Test
        void retrieveWithCachesEntityConfigurationFetch()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
                ecCache.put(LEAF_ID, leafEC, validInstantExp());
                ecCache.put(ANCHOR_ID, anchorEC, validInstantExp());

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        statementRetriever,
                        ecCache,
                        null);

                // When
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // Then
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());
                verify(statementRetriever, never()).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, never()).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithoutCachesEntityConfigurationFetch()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                // When
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // Then
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());
                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithCachesSubordinateStatementFetch()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();
                ssCache.put(subordinateStatementCacheKey(ANCHOR_ID, LEAF_ID), anchorAboutLeaf, validInstantExp());

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                // When
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        statementRetriever,
                        null, ssCache);

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // Then
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());
                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, never()).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithoutCachesSubordinateStatementFetch()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                // When
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // Then
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());
                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithCachesOnSecondRetrieval()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
                TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();

                // When
                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever, ecCache,
                                                                              ssCache);

                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // Then
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));

                // When
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                // Then
                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithoutCachesOnSecondRetrieval()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(statementRetriever);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                // Then
                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));

                // When
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                // Then
                verify(statementRetriever, times(2)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(2)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(2)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithCachesCheckExpiredEntityConfiguration()
                throws Exception {

                // Given - leaf EC cache entry expired; anchor EC cache entry still valid
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
                ecCache.put(LEAF_ID, leafEC, expiredInstantExp());
                ecCache.put(ANCHOR_ID, anchorEC, validInstantExp());

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        statementRetriever,
                        ecCache,
                        null);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                // Then - expired leaf ignored and refetched; valid anchor still from cache
                // (no SS cache)
                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, never()).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithCachesCheckExpiredSubordinateStatement()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();
                ssCache.put(subordinateStatementCacheKey(ANCHOR_ID, LEAF_ID), anchorAboutLeaf, expiredInstantExp());

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        statementRetriever,
                        null,
                        ssCache);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                // Then - expired SS ignored and refetched; ECs fetched (no EC cache)
                verify(statementRetriever, times(1)).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(LEAF_ID));
        }


        @Test
        void retrieveWithFetchEndpointStoreRefreshSkipsEntityConfigurationFetch()
                throws Exception {

                // Given - first retrieval records fetch endpoint; second uses store to refresh SS
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TestCache<EntityID, EntityConfiguration> ecCache = new TestCache<>();
                ecCache.put(LEAF_ID, leafEC, validInstantExp());
                ecCache.put(ANCHOR_ID, anchorEC, validInstantExp());

                TestCache<Pair<Issuer, Subject>, SubordinateStatement> ssCache = new TestCache<>();
                TestStore<EntityID, URI> fetchEndpointStore = new TestStore<>();

                EntityStatementRetriever statementRetriever = new EntityStatementRetrieverMock()
                        .putEC(anchorEC)
                        .putEC(leafEC)
                        .putSS(ANCHOR_ID, anchorAboutLeaf)
                        .create();

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        statementRetriever,
                        ecCache,
                        ssCache,
                        fetchEndpointStore);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When - first retrieval (via federation_fetch_endpoint; records endpoint in store)
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                ssCache.put(subordinateStatementCacheKey(ANCHOR_ID, LEAF_ID), anchorAboutLeaf, expiredInstantExp());

                // When - second retrieval (expired SS cache; refresh via stored fetch endpoint)
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                // Then - second retrieval skipped anchor EC network fetch
                verify(statementRetriever, never()).fetchEntityConfiguration(LEAF_ID);
                verify(statementRetriever, never()).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(2)).fetchSubordinateStatement(eq(ANCHOR_ID), argThat((Supplier<URI> s)->fetchEndpointURI(ANCHOR_ID).equals(s.get())), eq(LEAF_ID));
                assertEquals(fetchEndpointURI(ANCHOR_ID), fetchEndpointStore.get(ANCHOR_ID));
        }


        @Test
        void retrieveWithFetchEndpointStoreStaleEndpointFallsBackToEntityConfiguration()
                throws Exception {

                // Given - stored fetch endpoint returns 404; fall back to authority EC
                URI staleFetchEndpoint = URI.create(ANCHOR_ID.getValue() + "/stale");

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .fetchEndpoint()
                        .signingJWK(TA_JWK)
                        .jwks(TA_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .authorityHints(ANCHOR_ID)
                        .entityType(AI_AGENT_TYPE)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(TA_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TestStore<EntityID, URI> fetchEndpointStore = new TestStore<>();
                fetchEndpointStore.put(ANCHOR_ID, staleFetchEndpoint);

                EntityStatementRetriever statementRetriever = mock(EntityStatementRetriever.class);
                doReturn(leafEC).when(statementRetriever).fetchEntityConfiguration(LEAF_ID);
                doReturn(anchorEC).when(statementRetriever).fetchEntityConfiguration(ANCHOR_ID);
                doThrow(new IOException("Not found"))
                        .when(statementRetriever)
                        .fetchSubordinateStatement(eq(ANCHOR_ID), argThat((Supplier<URI> s)->staleFetchEndpoint.equals(s.get())), eq(LEAF_ID));
                doReturn(anchorAboutLeaf).when(statementRetriever)
                                         .fetchSubordinateStatement(eq(ANCHOR_ID), argThat((Supplier<URI> s)->fetchEndpointURI(ANCHOR_ID).equals(s.get())), eq(LEAF_ID));

                DefaultTrustChainRetriever retriever = newTrustChainRetriever(
                        statementRetriever,
                        null,
                        null,
                        fetchEndpointStore);
                retriever.initWithTrustAnchorEntityIDs(Collections.singleton(ANCHOR_ID),
                                                       TrustChainRetrieverSettings.DEFAULT);

                // When
                assertEquals(1, retriever.retrieve(LEAF_ID, AI_AGENT_TYPE, null).size());

                // Then
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), argThat((Supplier<URI> s)->staleFetchEndpoint.equals(s.get())), eq(LEAF_ID));
                verify(statementRetriever, times(1)).fetchEntityConfiguration(ANCHOR_ID);
                verify(statementRetriever, times(1)).fetchSubordinateStatement(eq(ANCHOR_ID), argThat((Supplier<URI> s)->fetchEndpointURI(ANCHOR_ID).equals(s.get())), eq(LEAF_ID));
                assertEquals(fetchEndpointURI(ANCHOR_ID), fetchEndpointStore.get(ANCHOR_ID));
        }
}