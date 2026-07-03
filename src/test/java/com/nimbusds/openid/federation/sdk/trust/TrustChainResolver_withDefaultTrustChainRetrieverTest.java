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

package com.nimbusds.openid.federation.sdk.trust;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityConfigurationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.FederationEntityMetadata;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatementClaimsSet;
import org.junit.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

public class TrustChainResolver_withDefaultTrustChainRetrieverTest {

        private static final RSAKey ANCHOR_JWK;
        private static final JWKSet ANCHOR_JWK_SET;

        private static final RSAKey LEAF_JWK;
        private static final JWKSet LEAF_JWK_SET;

        static {
                try {
                        ANCHOR_JWK = new RSAKeyGenerator(2048)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .keyIDFromThumbprint(true)
                                        .generate();
                        ANCHOR_JWK_SET = new JWKSet(ANCHOR_JWK.toPublicJWK());

                        LEAF_JWK = new RSAKeyGenerator(2048)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .keyIDFromThumbprint(true)
                                        .generate();
                        LEAF_JWK_SET = new JWKSet(LEAF_JWK.toPublicJWK());

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }

        private static final EntityID ANCHOR_ID = new EntityID("https://anchor.example.com");
        private static final EntityID LEAF_ID = new EntityID("https://leaf.example.com");

        private static EntityConfigurationBuilder mockEC(final EntityID entityID) {

                return new EntityConfigurationBuilder(entityID);
        }

        private static SubordinateStatementBuilder mockSS(final EntityID issuer, final EntityID subject) {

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
                                metadata.setFetchEndpointURI(fetchEndpointURI(entityID));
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

        private static EntityStatementRetriever createEntityStatementRetriever(
                        final EntityConfiguration anchorEC,
                        final EntityConfiguration leafEC,
                        final SubordinateStatement anchorAboutLeaf)
                        throws Exception {

                EntityStatementRetriever entityStatementRetriever = mock(EntityStatementRetriever.class);

                doReturn(anchorEC)
                                .when(entityStatementRetriever)
                                .fetchEntityConfiguration(ANCHOR_ID);

                doReturn(leafEC)
                                .when(entityStatementRetriever)
                                .fetchEntityConfiguration(LEAF_ID);

                doReturn(anchorAboutLeaf)
                                .when(entityStatementRetriever)
                                .fetchSubordinateStatement(ANCHOR_ID, fetchEndpointURI(ANCHOR_ID), LEAF_ID);

                return entityStatementRetriever;
        }

        private static URI fetchEndpointURI(final EntityID entityID) {

                return URI.create(entityID.getValue() + "/fetch");
        }

        @Test
        public void testResolveByEntityID_calledTwice_withDefaultTrustChainRetriever()
                        throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                                .fetchEndpoint()
                                .signingJWK(ANCHOR_JWK)
                                .jwks(ANCHOR_JWK_SET)
                                .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                                .signingJWK(LEAF_JWK)
                                .jwks(LEAF_JWK_SET)
                                .authorityHints(ANCHOR_ID)
                                .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                                .signedBy(ANCHOR_JWK)
                                .subjectJwks(LEAF_JWK_SET)
                                .build();

                EntityStatementRetriever entityStatementRetriever = createEntityStatementRetriever(
                                anchorEC,
                                leafEC,
                                anchorAboutLeaf);

                TrustChainResolver resolverUnderTest = new TrustChainResolver(
                                Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET),
                                TrustChainResolveSettings.DEFAULT,
                                new DefaultTrustChainRetriever(entityStatementRetriever));

                // When
                TrustChainSet firstResolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, null);
                TrustChainSet secondResolvedChains = resolverUnderTest.resolveTrustChains(LEAF_ID, null);

                // Then
                assertEquals(1, firstResolvedChains.size());
                assertEquals(1, secondResolvedChains.size());
                assertEquals(LEAF_ID, firstResolvedChains.getShortest().getSubjectEntityConfiguration()
                                .getClaimsSet().getSubjectEntityID());
                assertEquals(LEAF_ID, secondResolvedChains.getShortest().getSubjectEntityConfiguration()
                                .getClaimsSet().getSubjectEntityID());
        }

        @Test
        public void testResolveByEntityConfiguration_calledTwice_withDefaultTrustChainRetriever()
                        throws Exception {

                // Given
                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                                .fetchEndpoint()
                                .signingJWK(ANCHOR_JWK)
                                .jwks(ANCHOR_JWK_SET)
                                .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                                .signingJWK(LEAF_JWK)
                                .jwks(LEAF_JWK_SET)
                                .authorityHints(ANCHOR_ID)
                                .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                                .signedBy(ANCHOR_JWK)
                                .subjectJwks(LEAF_JWK_SET)
                                .build();

                EntityStatementRetriever entityStatementRetriever = createEntityStatementRetriever(
                                anchorEC,
                                leafEC,
                                anchorAboutLeaf);

                TrustChainResolver resolverUnderTest = new TrustChainResolver(
                                Collections.singletonMap(ANCHOR_ID, ANCHOR_JWK_SET),
                                TrustChainResolveSettings.DEFAULT,
                                new DefaultTrustChainRetriever(entityStatementRetriever));

                // When
                TrustChainSet firstResolvedChains = resolverUnderTest.resolveTrustChains(leafEC);
                TrustChainSet secondResolvedChains = resolverUnderTest.resolveTrustChains(leafEC);

                // Then
                assertEquals(1, firstResolvedChains.size());
                assertEquals(1, secondResolvedChains.size());
                assertEquals(LEAF_ID, firstResolvedChains.getShortest().getSubjectEntityConfiguration()
                                .getClaimsSet().getSubjectEntityID());
                assertEquals(LEAF_ID, secondResolvedChains.getShortest().getSubjectEntityConfiguration()
                                .getClaimsSet().getSubjectEntityID());
        }

}
