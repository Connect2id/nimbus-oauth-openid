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


import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatementClaimsSet;
import com.nimbusds.openid.federation.sdk.policy.constraints.*;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static com.nimbusds.openid.federation.sdk.trust.TrustChainTest.*;
import static org.junit.jupiter.api.Assertions.*;


class TrustChainSetTest {


        @Test
        void empty() {

                TrustChainSet set = new TrustChainSet();

                assertNull(set.getShortest());

                assertTrue(set.filter(new Constraints()).isEmpty());
        }


        @Test
        void withTwoTrustChains()
                throws Exception {

                // trust chain with leaf and anchor
                EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);

                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = (SubordinateStatementClaimsSet)createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID), false);
                SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.sign(anchorClaimsAboutLeaf, ANCHOR_RSA_JWK);

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain minimalChain = new TrustChain(leafEC, subordinateStatements);
                assertEquals(1, minimalChain.length());

                // trust chain with leaf, intermediate and anchor
                leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);

                SubordinateStatementClaimsSet intermediateClaimsAboutLeaf = (SubordinateStatementClaimsSet)createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
                SubordinateStatement intermediateStmtAboutLeaf = SubordinateStatement.sign(intermediateClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

                SubordinateStatementClaimsSet anchorClaimsAboutIntermediate = (SubordinateStatementClaimsSet)createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
                SubordinateStatement anchorStmtAboutIntermediate = SubordinateStatement.sign(anchorClaimsAboutIntermediate, ANCHOR_RSA_JWK);

                subordinateStatements = Arrays.asList(intermediateStmtAboutLeaf, anchorStmtAboutIntermediate);
                TrustChain longerChain = new TrustChain(leafEC, subordinateStatements);
                assertEquals(2, longerChain.length());

                TrustChainSet set = new TrustChainSet();
                set.add(minimalChain);
                set.add(longerChain);

                assertEquals(2, set.size());

                // get the shortest trust chain
                assertEquals(minimalChain, set.getShortest());

                // default (no) constraints
                assertEquals(set, set.filter(new Constraints()));

                // max_path_length=0 (zero intermediates)
                assertEquals(Collections.singleton(minimalChain), set.filter(new Constraints(0)));

                // max_path_length=1 (one intermediate)
                assertEquals(set, set.filter(new Constraints(1)));

                // max_path_length=2 (two intermediates)
                assertEquals(set, set.filter(new Constraints(2)));

                // naming_constraints
                assertTrue(set.filter(
                        new Constraints(
                                -1,
                                new NamingConstraints(
                                        null,
                                        Collections.singletonList(new EntityIDExactMatch(OP_ID))
                                ),
                                null
                        )
                ).isEmpty());

                // allowed_entity_types
                assertEquals(
                        set,
                        set.filter(
                                new Constraints(
                                        -1,
                                        NamingConstraints.NONE,
                                        new AllowedEntityTypes(Collections.singleton(EntityType.OPENID_PROVIDER))
                                )
                        )
                );

                // allowed_entity_types
                assertTrue(set.filter(
                        new Constraints(
                                -1,
                                NamingConstraints.NONE,
                                new AllowedEntityTypes(Collections.singleton(EntityType.OAUTH_RESOURCE))
                        )
                ).isEmpty());
        }


        @Test
        void oneLongTrustChain()
                throws Exception {

                // trust chain with leaf, intermediate and anchor
                EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);

                SubordinateStatementClaimsSet intermediateClaimsAboutLeaf = (SubordinateStatementClaimsSet)createClaimsSetForOP(new Issuer(INTERMEDIATE_ID), new Subject(OP_ID), false);
                SubordinateStatement intermediateStmtAboutLeaf = SubordinateStatement.sign(intermediateClaimsAboutLeaf, INTERMEDIATE_RSA_JWK);

                SubordinateStatementClaimsSet anchorClaimsAboutIntermediate = (SubordinateStatementClaimsSet)createClaimsSetForIntermediate(new Issuer(ANCHOR_ID), new Subject(INTERMEDIATE_ID), false);
                SubordinateStatement anchorStmtAboutIntermediate = SubordinateStatement.sign(anchorClaimsAboutIntermediate, ANCHOR_RSA_JWK);

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intermediateStmtAboutLeaf, anchorStmtAboutIntermediate);
                TrustChain chain = new TrustChain(leafEC, subordinateStatements);
                assertEquals(2, chain.length());

                TrustChainSet set = new TrustChainSet();
                set.add(chain);

                assertEquals(1, set.size());

                // get the shortest trust chain
                assertEquals(chain, set.getShortest());

                // default (no) constraints
                assertEquals(set, set.filter(new Constraints()));

                // max_path_length=0 (zero intermediates)
                assertTrue(set.filter(new Constraints(0)).isEmpty());

                // max_path_length=1 (one intermediate)
                assertEquals(set, set.filter(new Constraints(1)));

                // max_path_length=2 (two intermediates)
                assertEquals(set, set.filter(new Constraints(2)));
        }
}
