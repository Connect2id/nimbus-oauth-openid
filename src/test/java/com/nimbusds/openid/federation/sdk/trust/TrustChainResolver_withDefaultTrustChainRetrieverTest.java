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
import java.util.Collections;
import java.util.Date;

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


        @Test
        public void testResolveByEntityID_calledTwice_withDefaultTrustChainRetriever()
                throws Exception {

                // Given
                EntityConfiguration anchorEC = createEntityConfiguration(
                        ANCHOR_ID,
                        ANCHOR_JWK,
                        ANCHOR_JWK_SET,
                        true,
                        null);

                EntityConfiguration leafEC = createEntityConfiguration(
                        LEAF_ID,
                        LEAF_JWK,
                        LEAF_JWK_SET,
                        false,
                        ANCHOR_ID);

                SubordinateStatement anchorAboutLeaf = createSubordinateStatement(
                        ANCHOR_ID,
                        LEAF_ID,
                        ANCHOR_JWK,
                        LEAF_JWK_SET);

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
                EntityConfiguration anchorEC = createEntityConfiguration(
                        ANCHOR_ID,
                        ANCHOR_JWK,
                        ANCHOR_JWK_SET,
                        true,
                        null);

                EntityConfiguration leafEC = createEntityConfiguration(
                        LEAF_ID,
                        LEAF_JWK,
                        LEAF_JWK_SET,
                        false,
                        ANCHOR_ID);

                SubordinateStatement anchorAboutLeaf = createSubordinateStatement(
                        ANCHOR_ID,
                        LEAF_ID,
                        ANCHOR_JWK,
                        LEAF_JWK_SET);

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
                        .fetchSubordinateStatement(fetchEndpointURI(ANCHOR_ID), LEAF_ID);

                return entityStatementRetriever;
        }


        private static EntityConfiguration createEntityConfiguration(
                final EntityID entityID,
                final RSAKey signingJWK,
                final JWKSet jwkSet,
                final boolean withFetchEndpoint,
                final EntityID authorityHint) {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());

                EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                        entityID,
                        DateUtils.fromSecondsSinceEpoch(nowTS),
                        DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                        jwkSet.toPublicJWKSet());

                if (withFetchEndpoint) {
                        FederationEntityMetadata federationEntityMetadata = new FederationEntityMetadata();
                        federationEntityMetadata.setFetchEndpointURI(fetchEndpointURI(entityID));
                        claims.setMetadata(EntityType.FEDERATION_ENTITY, federationEntityMetadata.toJSONObject());
                }

                if (authorityHint != null) {
                        claims.setAuthorityHints(Collections.singletonList(authorityHint));
                }

                try {
                        return EntityConfiguration.sign(claims, signingJWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static SubordinateStatement createSubordinateStatement(
                final EntityID issuer,
                final EntityID subject,
                final RSAKey signingJWK,
                final JWKSet subjectJWKSet) {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());

                SubordinateStatementClaimsSet claims = new SubordinateStatementClaimsSet(
                        new Issuer(issuer.getValue()),
                        new Subject(subject.getValue()),
                        DateUtils.fromSecondsSinceEpoch(nowTS),
                        DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                        subjectJWKSet.toPublicJWKSet());

                try {
                        return SubordinateStatement.sign(claims, signingJWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static URI fetchEndpointURI(final EntityID entityID) {

                return URI.create(entityID.getValue() + "/fetch");
        }
}