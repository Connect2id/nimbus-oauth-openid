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
import com.nimbusds.openid.federation.sdk.entities.*;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


public class AnchoredSubordinateStatementChainTest {


        private static final EntityID TA = new EntityID("https://ta.example.com");


        private static final RSAKey TA_JWK;


        private static final JWKSet TA_JWK_SET;


        private static final EntityID LEAF = new EntityID("https://leaf.example.com");


        private static final RSAKey LEAF_JWK;


        private static final JWKSet LEAF_JWK_SET;


        private static final EntityID INTERMEDIATE = new EntityID("https://intermediate.example.com");


        private static final RSAKey INTERMEDIATE_JWK;


        private static final JWKSet INTERMEDIATE_JWK_SET;


        static {
                try {
                        TA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        TA_JWK_SET = new JWKSet(TA_JWK.toPublicJWK());

                        LEAF_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        LEAF_JWK_SET = new JWKSet(LEAF_JWK.toPublicJWK());

                        INTERMEDIATE_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        INTERMEDIATE_JWK_SET = new JWKSet(INTERMEDIATE_JWK.toPublicJWK());

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public static EntityConfiguration createAnchorEC() {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityConfigurationClaimsSet ecClaimsSet = new EntityConfigurationClaimsSet(
                        TA,
                        iat,
                        exp,
                        TA_JWK_SET.toPublicJWKSet()
                );

                FederationEntityMetadata taMetadata = new FederationEntityMetadata();
                taMetadata.setFetchEndpointURI(URI.create(TA + "/api/fetch"));
                ecClaimsSet.setMetadata(EntityType.FEDERATION_ENTITY, taMetadata.toJSONObject());
                try {
                        return EntityConfiguration.sign(ecClaimsSet, TA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public static SubordinateStatement createSSAboutLeaf(final EntityID issuer,
                                                             final RSAKey signingJWK) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                SubordinateStatementClaimsSet ssClaimsSet = new SubordinateStatementClaimsSet(
                        issuer,
                        LEAF,
                        iat,
                        exp,
                        LEAF_JWK_SET.toPublicJWKSet()
                );
                try {
                        return SubordinateStatement.sign(ssClaimsSet, signingJWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public static SubordinateStatement createSSAboutIntermediate(final EntityID issuer,
                                                                     final RSAKey signingJWK) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                SubordinateStatementClaimsSet ssClaimsSet = new SubordinateStatementClaimsSet(
                        issuer,
                        INTERMEDIATE,
                        iat,
                        exp,
                        INTERMEDIATE_JWK_SET.toPublicJWKSet()
                );
                try {
                        return SubordinateStatement.sign(ssClaimsSet, signingJWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void minimalChain() {

                SubordinateStatement ss = createSSAboutLeaf(TA, TA_JWK);
                EntityConfiguration taEC = createAnchorEC();

                AnchoredSubordinateStatementChain chain = new AnchoredSubordinateStatementChain(Collections.singletonList(ss), taEC);
                assertEquals(Collections.singletonList(ss), chain.getSubordinateStatements());
                assertEquals(taEC, chain.getTrustAnchorEntityConfiguration());
        }


        @Test
        void chainWithMultipleSubordinateStatements() {

                SubordinateStatement ss_1 = createSSAboutLeaf(INTERMEDIATE, INTERMEDIATE_JWK);
                SubordinateStatement ss_2 = createSSAboutIntermediate(TA, TA_JWK);
                EntityConfiguration taEC = createAnchorEC();

                List<SubordinateStatement> sss = Arrays.asList(ss_1, ss_2);

                AnchoredSubordinateStatementChain chain = new AnchoredSubordinateStatementChain(sss, taEC);
                assertEquals(sss, chain.getSubordinateStatements());
                assertEquals(taEC, chain.getTrustAnchorEntityConfiguration());
        }


        @Test
        void nullSubordinateStatements() {
                EntityConfiguration taEC = createAnchorEC();
                assertThrows(NullPointerException.class, ()->{
                        new AnchoredSubordinateStatementChain(null, taEC);
                });
        }


        @Test
        void nullTrustAnchorEntityConfiguration() {
                SubordinateStatement ss = createSSAboutLeaf(TA, TA_JWK);
                assertThrows(NullPointerException.class, ()->{
                        new AnchoredSubordinateStatementChain(Collections.singletonList(ss), null);
                });
        }


        @Test
        void emptySubordinateStatements() {

                EntityConfiguration taEC = createAnchorEC();
                try {
                        new AnchoredSubordinateStatementChain(Collections.emptyList(), taEC);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The subordinate statements must not be empty", e.getMessage());
                }
        }
}