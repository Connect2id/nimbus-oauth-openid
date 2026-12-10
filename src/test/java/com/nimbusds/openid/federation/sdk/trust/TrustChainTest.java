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
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.oauth2.sdk.util.Pair;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.constraints.*;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataParameterPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.ConditionalCombination;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.GTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.*;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;


public class TrustChainTest {


        public static final EntityID ANCHOR_ID = new EntityID("https://federation.example.com");


        public static final RSAKey ANCHOR_RSA_JWK;


        public static final JWKSet ANCHOR_JWK_SET;


        public static final FederationEntityMetadata ANCHOR_METADATA;


        public static final EntityID INTERMEDIATE_ID = new EntityID("https://some-org.example.com");


        public static final RSAKey INTERMEDIATE_RSA_JWK;


        public static final JWKSet INTERMEDIATE_JWK_SET;


        public static final FederationEntityMetadata INTERMEDIATE_METADATA;


        public static final EntityID OP_ID = new EntityID("https://op.c2id.com");


        public static final RSAKey OP_RSA_JWK;


        public static final JWKSet OP_JWK_SET;


        public static final OIDCProviderMetadata OP_METADATA;


        static {
                try {
                        // Trust anchor
                        ANCHOR_RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        ANCHOR_JWK_SET = new JWKSet(ANCHOR_RSA_JWK.toPublicJWK());

                        // Intermediate
                        INTERMEDIATE_RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        INTERMEDIATE_JWK_SET = new JWKSet(INTERMEDIATE_RSA_JWK.toPublicJWK());

                        // OP
                        OP_RSA_JWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        OP_JWK_SET = new JWKSet(OP_RSA_JWK.toPublicJWK());

                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }

                ANCHOR_METADATA = new FederationEntityMetadata();
                ANCHOR_METADATA.setFetchEndpointURI(URI.create(ANCHOR_ID + "/api/fetch"));
                ANCHOR_METADATA.setListEndpointURI(URI.create(ANCHOR_ID + "/api/list"));

                INTERMEDIATE_METADATA = new FederationEntityMetadata();
                INTERMEDIATE_METADATA.setFetchEndpointURI(URI.create(INTERMEDIATE_ID + "/api/fetch"));
                INTERMEDIATE_METADATA.setListEndpointURI(URI.create(INTERMEDIATE_ID + "/api/list"));

                OP_METADATA = new OIDCProviderMetadata(
                        new Issuer(OP_ID),
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("https://op.c2id.com/jwks.json"));
                OP_METADATA.setAuthorizationEndpointURI(URI.create("https://op.c2id.com/login"));
                OP_METADATA.setTokenEndpointURI(URI.create("https://op.c2id.com/token"));
                OP_METADATA.applyDefaults();
        }


        public static EntityStatementClaimsSet createClaimsSetForOP(final Issuer iss,
                                                                    final Subject sub,
                                                                    final boolean includeMetadata) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityStatementClaimsSet claimsSet;
                if (iss.getValue().equals(sub.getValue())) {
                        claimsSet = new EntityConfigurationClaimsSet(
                                new EntityID(iss),
                                iat,
                                exp,
                                OP_JWK_SET);
                } else {
                        claimsSet = new SubordinateStatementClaimsSet(
                                iss,
                                sub,
                                iat,
                                exp,
                                OP_JWK_SET);
                }
                if (includeMetadata) {
                        claimsSet.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
                }
                return claimsSet;
        }


        public static EntityConfigurationClaimsSet createClaimsSetForOP() {

                return (EntityConfigurationClaimsSet)createClaimsSetForOP(new Issuer(OP_ID), new Subject(OP_ID), true);
        }


        public static EntityStatementClaimsSet createClaimsSetForIntermediate(final Issuer iss,
                                                                              final Subject sub,
                                                                              final boolean includeMetadata) {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityStatementClaimsSet claimsSet;
                if (iss.getValue().equals(sub.getValue())) {
                        claimsSet = new EntityConfigurationClaimsSet(
                                new EntityID(iss),
                                iat,
                                exp,
                                INTERMEDIATE_JWK_SET);
                } else {
                        claimsSet = new SubordinateStatementClaimsSet(
                                iss,
                                sub,
                                iat,
                                exp,
                                INTERMEDIATE_JWK_SET);
                }

                if (includeMetadata) {
                        claimsSet.setMetadata(EntityType.FEDERATION_ENTITY, INTERMEDIATE_METADATA.toJSONObject());
                }

                return claimsSet;
        }


        public static EntityConfigurationClaimsSet createClaimsSetForAnchor() {

                Date now = new Date();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                EntityConfigurationClaimsSet ecClaimsSet = new EntityConfigurationClaimsSet(
                        ANCHOR_ID,
                        iat,
                        exp,
                        ANCHOR_JWK_SET.toPublicJWKSet());
                ecClaimsSet.setMetadata(EntityType.FEDERATION_ENTITY, ANCHOR_METADATA.toJSONObject());
                return ecClaimsSet;
        }


        public static TrustChain createSampleTrustChain() {

                EntityConfiguration leafEC = mockLeafEC();
                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();
                try {
                        return new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));
                } catch (InvalidTrustChainException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void equalsAndHashCode()
                throws Exception {

                TrustChain chain1 = createSampleTrustChain();
                TrustChain chain2 = TrustChain.parseSerialized(chain1.toSerializedJWTs());

                assertEquals(chain1, chain2);
                assertEquals(chain1.hashCode(), chain2.hashCode());
        }


        @Test
        void notEqualsAndHashCode()
                throws Exception {

                // Trust chain with 1 subordinate statement
                TrustChain chain1 = createSampleTrustChain();

                // Trust chain with 2 subordinate statements
                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();
                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();
                TrustChain chain2 = new TrustChain(
                        chain1.getSubjectEntityConfiguration(),
                        Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt));

                assertNotEquals(chain1, chain2);
                assertNotEquals(chain1.hashCode(), chain2.hashCode());
        }


        private static EntityConfiguration mockLeafEC() {

                try {
                        return EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static EntityConfiguration mockLeafEC(final boolean withOpenIDProviderMetadata) {

                if (withOpenIDProviderMetadata) {
                        return mockLeafEC();
                }

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                return mockLeafEC(
                        DateUtils.fromSecondsSinceEpoch(nowTS),
                        DateUtils.fromSecondsSinceEpoch(nowTS + 60),
                        false);
        }


        private static EntityConfiguration mockLeafEC(final Date iat,
                                                      final Date exp,
                                                      final boolean withOpenIDProviderMetadata) {

                EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                        OP_ID,
                        iat,
                        exp,
                        OP_JWK_SET);

                if (withOpenIDProviderMetadata) {
                        claims.setMetadata(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
                }

                try {
                        return EntityConfiguration.sign(claims, OP_RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static EntityConfiguration mockAnchorEC() {

                try {
                        return EntityConfiguration.sign(createClaimsSetForAnchor(), ANCHOR_RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static SubordinateStatement mockAnchorAboutLeaf() {

                return mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .build();
        }


        private static SubordinateStatement mockIntAboutLeaf() {

                return mockSS()
                        .issuer(INTERMEDIATE_ID)
                        .subject(OP_ID)
                        .signingJWK(INTERMEDIATE_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .build();
        }


        private static SubordinateStatement mockAnchorAboutInt() {

                return mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(INTERMEDIATE_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(INTERMEDIATE_JWK_SET)
                        .build();
        }


        private static SubordinateStatementClaimsSet mockAnchorAboutLeafClaims() {

                return (SubordinateStatementClaimsSet)createClaimsSetForOP(new Issuer(ANCHOR_ID), new Subject(OP_ID),
                                                                           false);
        }


        private static SubordinateStatementClaimsSet mockIntAboutLeafClaims() {

                return (SubordinateStatementClaimsSet)createClaimsSetForOP(new Issuer(INTERMEDIATE_ID),
                                                                           new Subject(OP_ID), false);
        }


        private static SubordinateStatementClaimsSet mockAnchorAboutIntClaims() {

                return (SubordinateStatementClaimsSet)createClaimsSetForIntermediate(new Issuer(ANCHOR_ID),
                                                                                     new Subject(INTERMEDIATE_ID), false);
        }


        private static MockSSBuilder mockSS() {

                return new MockSSBuilder();
        }


        private static final class MockSSBuilder {


                private SubordinateStatementClaimsSet claimsSet;


                private EntityID issuer;


                private EntityID subject;


                private RSAKey signingJWK;


                private JWKSet subjectJwks;


                private Date iat;


                private Date exp;


                private Consumer<SubordinateStatementClaimsSet> customizer;


                MockSSBuilder claimsSet(final SubordinateStatementClaimsSet claimsSet) {

                        this.claimsSet = claimsSet;
                        return this;
                }


                MockSSBuilder issuer(final EntityID issuer) {

                        this.issuer = issuer;
                        return this;
                }


                MockSSBuilder subject(final EntityID subject) {

                        this.subject = subject;
                        return this;
                }


                MockSSBuilder signingJWK(final RSAKey signingJWK) {

                        this.signingJWK = signingJWK;
                        return this;
                }


                MockSSBuilder subjectJwks(final JWKSet subjectJwks) {

                        this.subjectJwks = subjectJwks;
                        return this;
                }


                MockSSBuilder iat(final Date iat) {

                        this.iat = iat;
                        return this;
                }


                MockSSBuilder exp(final Date exp) {

                        this.exp = exp;
                        return this;
                }


                MockSSBuilder customize(final Consumer<SubordinateStatementClaimsSet> customizer) {

                        this.customizer = customizer;
                        return this;
                }


                SubordinateStatement build() {

                        final SubordinateStatementClaimsSet claims;

                        if (claimsSet != null) {
                                claims = claimsSet;
                        } else {
                                if (issuer == null || subject == null || signingJWK == null || subjectJwks == null) {
                                        throw new IllegalStateException(
                                                "issuer, subject, signingJWK and subjectJwks are required");
                                }
                                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                                Date effectiveIat = iat != null ? iat : DateUtils.fromSecondsSinceEpoch(nowTS);
                                Date effectiveExp = exp != null ? exp : DateUtils.fromSecondsSinceEpoch(nowTS + 60);
                                claims = new SubordinateStatementClaimsSet(
                                        new Issuer(issuer.getValue()),
                                        new Subject(subject.getValue()),
                                        effectiveIat,
                                        effectiveExp,
                                        subjectJwks.toPublicJWKSet());
                                if (customizer != null) {
                                        customizer.accept(claims);
                                }
                        }

                        if (signingJWK == null) {
                                throw new IllegalStateException("signingJWK is required");
                        }

                        try {
                                return SubordinateStatement.sign(claims, signingJWK);
                        } catch (JOSEException e) {
                                throw new RuntimeException(e);
                        }
                }
        }


        @Test
        void constants() {

                assertEquals("application/trust-chain+json", TrustChain.CONTENT_TYPE.toString());
        }


        // Anchor -> OP
        @Test
        void minimal()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
                assertNull(trustChain.getTrustAnchorConfiguration());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                // Iterator from leaf
                Iterator<EntityStatement> it = trustChain.iteratorFromSubject();

                assertTrue(it.hasNext());
                assertEquals(leafEC, it.next());

                assertTrue(it.hasNext());
                assertEquals(anchorStmtAboutLeaf, it.next());

                assertFalse(it.hasNext());
                assertNull(it.next());

                assertEquals(1, trustChain.length());

                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies()
                                     .isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY)
                                     .getMetadataParameterPolicies().isEmpty());

                // Serialise and parse
                List<String> serializedJWTs = trustChain.toSerializedJWTs();
                assertEquals(2, serializedJWTs.size());
                trustChain = TrustChain.parseSerialized(serializedJWTs);
                assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
                assertEquals(anchorStmtAboutLeaf.getClaimsSet(),
                             trustChain.getSubordinateStatements().get(0).getClaimsSet());
                assertNull(trustChain.getTrustAnchorConfiguration());
                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                // Parsed trust chain must equals original
                assertEquals(trustChain, TrustChain.parseSerialized(serializedJWTs));
                assertEquals(trustChain.hashCode(), TrustChain.parseSerialized(serializedJWTs).hashCode());
        }


        @Test
        void verifySignatureDisallowedJWSAlgorithm()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                TrustChain trustChain = new TrustChain(
                        leafEC,
                        Collections.singletonList(anchorStmtAboutLeaf));

                try {
                        trustChain.verifySignatures(ANCHOR_JWK_SET, Collections.singletonList(JWSAlgorithm.ES256));
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertTrue(e.getMessage().contains("JWS algorithm not permitted"));
                }
        }


        // Anchor -> Intermediate -> OP
        @Test
        void withIntermediate()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
                assertNull(trustChain.getTrustAnchorConfiguration());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertNotNull(trustChain.resolveExpirationTime());

                // Iterator from leaf
                Iterator<EntityStatement> it = trustChain.iteratorFromSubject();

                assertTrue(it.hasNext());
                assertEquals(leafEC, it.next());

                assertTrue(it.hasNext());
                assertEquals(intStmtAboutLeaf, it.next());

                assertTrue(it.hasNext());
                assertEquals(anchorStmtAboutInt, it.next());

                assertFalse(it.hasNext());
                assertNull(it.next());

                assertEquals(2, trustChain.length());

                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies()
                                     .isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY)
                                     .getMetadataParameterPolicies().isEmpty());

                // Serialise and parse
                List<String> serializedJWTs = trustChain.toSerializedJWTs();
                assertEquals(3, serializedJWTs.size());
                trustChain = TrustChain.parseSerialized(serializedJWTs);
                assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
                assertEquals(intStmtAboutLeaf.getClaimsSet(),
                             trustChain.getSubordinateStatements().get(0).getClaimsSet());
                assertEquals(anchorStmtAboutInt.getClaimsSet(),
                             trustChain.getSubordinateStatements().get(1).getClaimsSet());
                assertNull(trustChain.getTrustAnchorConfiguration());
                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                // Parsed trust chain must equals original
                assertEquals(trustChain, TrustChain.parseSerialized(serializedJWTs));
                assertEquals(trustChain.hashCode(), TrustChain.parseSerialized(serializedJWTs).hashCode());
        }


        // Anchor -> Intermediate -> OP
        @Test
        void withIntermediateWithConstraints()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatementClaimsSet anchorClaimsAboutInt = mockAnchorAboutIntClaims();
                NamingConstraints namingConstraints = new NamingConstraints(
                        Arrays.asList(new EntityIDExactMatch(INTERMEDIATE_ID), new EntityIDExactMatch(OP_ID)),
                        Collections.singletonList(
                                new EntityIDExactMatch(new EntityID("https://notallowed.com"))));
                AllowedEntityTypes entityTypeConstraint = new AllowedEntityTypes(
                        Collections.singleton(EntityType.OPENID_PROVIDER));
                Constraints constraints = new Constraints(1, namingConstraints, entityTypeConstraint);
                anchorClaimsAboutInt.setConstraints(constraints);
                SubordinateStatement anchorStmtAboutInt = mockSS().claimsSet(anchorClaimsAboutInt)
                                                                  .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
                assertNull(trustChain.getTrustAnchorConfiguration());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertNotNull(trustChain.resolveExpirationTime());

                // Iterator from leaf
                Iterator<EntityStatement> it = trustChain.iteratorFromSubject();

                assertTrue(it.hasNext());
                assertEquals(leafEC, it.next());

                assertTrue(it.hasNext());
                assertEquals(intStmtAboutLeaf, it.next());

                assertTrue(it.hasNext());
                assertEquals(anchorStmtAboutInt, it.next());

                assertFalse(it.hasNext());
                assertNull(it.next());

                assertEquals(2, trustChain.length());

                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies()
                                     .isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY)
                                     .getMetadataParameterPolicies().isEmpty());

                // Serialise and parse
                List<String> serializedJWTs = trustChain.toSerializedJWTs();
                assertEquals(3, serializedJWTs.size());
                trustChain = TrustChain.parseSerialized(serializedJWTs);
                assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
                assertEquals(intStmtAboutLeaf.getClaimsSet(),
                             trustChain.getSubordinateStatements().get(0).getClaimsSet());
                assertEquals(anchorStmtAboutInt.getClaimsSet().toJWTClaimsSet(),
                             trustChain.getSubordinateStatements().get(1).getClaimsSet().toJWTClaimsSet());
                assertNull(trustChain.getTrustAnchorConfiguration());
                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                // Parsed trust chain must equals original
                assertEquals(trustChain, TrustChain.parseSerialized(serializedJWTs));
                assertEquals(trustChain.hashCode(), TrustChain.parseSerialized(serializedJWTs).hashCode());
        }


        // Anchor -> OP
        @Test
        void minimalWithAnchorEC()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                EntityConfiguration anchorEC = mockAnchorEC();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
                assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                // Iterator from leaf
                Iterator<EntityStatement> it = trustChain.iteratorFromSubject();

                assertTrue(it.hasNext());
                assertEquals(leafEC, it.next());

                assertTrue(it.hasNext());
                assertEquals(anchorStmtAboutLeaf, it.next());

                assertTrue(it.hasNext());
                assertEquals(anchorEC, it.next());

                assertFalse(it.hasNext());
                assertNull(it.next());

                assertEquals(1, trustChain.length());

                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies()
                                     .isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY)
                                     .getMetadataParameterPolicies().isEmpty());

                // Serialise and parse
                List<String> serializedJWTs = trustChain.toSerializedJWTs();
                assertEquals(3, serializedJWTs.size());
                trustChain = TrustChain.parseSerialized(serializedJWTs);
                assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
                assertEquals(anchorStmtAboutLeaf.getClaimsSet(),
                             trustChain.getSubordinateStatements().get(0).getClaimsSet());
                assertEquals(anchorEC.getClaimsSet(), trustChain.getTrustAnchorConfiguration().getClaimsSet());
                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                // Parsed trust chain must equals original
                assertEquals(trustChain, TrustChain.parseSerialized(serializedJWTs));
                assertEquals(trustChain.hashCode(), TrustChain.parseSerialized(serializedJWTs).hashCode());
        }


        // Anchor -> Intermediate -> OP
        @Test
        void withIntermediateWithAnchorEC()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                EntityConfiguration anchorEC = mockAnchorEC();

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());
                assertEquals(anchorEC, trustChain.getTrustAnchorConfiguration());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertNotNull(trustChain.resolveExpirationTime());

                // Iterator from leaf
                Iterator<EntityStatement> it = trustChain.iteratorFromSubject();

                assertTrue(it.hasNext());
                assertEquals(leafEC, it.next());

                assertTrue(it.hasNext());
                assertEquals(intStmtAboutLeaf, it.next());

                assertTrue(it.hasNext());
                assertEquals(anchorStmtAboutInt, it.next());

                assertTrue(it.hasNext());
                assertEquals(anchorEC, it.next());

                assertFalse(it.hasNext());
                assertNull(it.next());

                assertEquals(2, trustChain.length());

                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).getMetadataParameterPolicies()
                                     .isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY)
                                     .getMetadataParameterPolicies().isEmpty());

                // Serialise and parse
                List<String> serializedJWTs = trustChain.toSerializedJWTs();
                assertEquals(4, serializedJWTs.size());
                trustChain = TrustChain.parseSerialized(serializedJWTs);
                assertEquals(leafEC.getClaimsSet(), trustChain.getSubjectEntityConfiguration().getClaimsSet());
                assertEquals(intStmtAboutLeaf.getClaimsSet(),
                             trustChain.getSubordinateStatements().get(0).getClaimsSet());
                assertEquals(anchorStmtAboutInt.getClaimsSet(),
                             trustChain.getSubordinateStatements().get(1).getClaimsSet());
                assertEquals(anchorEC.getClaimsSet(), trustChain.getTrustAnchorConfiguration().getClaimsSet());
                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                // Parsed trust chain must equals original
                assertEquals(trustChain, TrustChain.parseSerialized(serializedJWTs));
                assertEquals(trustChain.hashCode(), TrustChain.parseSerialized(serializedJWTs).hashCode());
        }


        @Test
        void minimalResolveExpirationTime()
                throws Exception {

                Date now = DateUtils.nowWithSecondsPrecision();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date nearestExp = DateUtils.fromSecondsSinceEpoch(nowTS + 10);

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = mockAnchorAboutLeafClaims();
                // Override exp
                anchorClaimsAboutLeaf = new SubordinateStatementClaimsSet(
                        new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
                                .expirationTime(nearestExp)
                                .build());
                SubordinateStatement anchorStmtAboutLeaf = mockSS().claimsSet(anchorClaimsAboutLeaf)
                                                                   .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(nearestExp, trustChain.resolveExpirationTime());

                assertTrue(trustChain.isExpired(
                        DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) + 1000)));
                assertFalse(trustChain.isExpired(
                        DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) - 1000)));
        }


        @Test
        void withIntermediateResolveExpirationTime()
                throws Exception {

                Date now = DateUtils.nowWithSecondsPrecision();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date nearestExp = DateUtils.fromSecondsSinceEpoch(nowTS + 10);

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatementClaimsSet intClaimsAboutLeaf = mockIntAboutLeafClaims();
                // Override exp
                intClaimsAboutLeaf = new SubordinateStatementClaimsSet(
                        new JWTClaimsSet.Builder(intClaimsAboutLeaf.toJWTClaimsSet())
                                .expirationTime(nearestExp)
                                .build());
                SubordinateStatement intStmtAboutLeaf = mockSS().claimsSet(intClaimsAboutLeaf)
                                                                .signingJWK(INTERMEDIATE_RSA_JWK).build();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(nearestExp, trustChain.resolveExpirationTime());

                assertTrue(trustChain.isExpired(
                        DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) + 1000)));
                assertFalse(trustChain.isExpired(
                        DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(nearestExp) - 1000)));
        }


        @Test
        void constructorNullLeaf()
                throws Exception {
                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();
                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                assertThrows(NullPointerException.class, ()->{

                        // Throws NPE
                        new TrustChain(null, subordinateStatements);
                });
        }


        @Test
        void constructorNullSuperiors() {

                EntityConfiguration leafEC = mockLeafEC();

                try {
                        new TrustChain(leafEC, null);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: There must be at least one subordinate statement",
                                     e.getMessage());
                }
        }


        @Test
        void constructorEmptySuperiors() {

                EntityConfiguration leafEC = mockLeafEC();

                try {
                        new TrustChain(leafEC, Collections.emptyList());
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: There must be at least one subordinate statement",
                                     e.getMessage());
                }
        }


        @Test
        void constructorBrokenSubIssChainInSubjectEC()
                throws Exception {

                // Replace sub + iss with another
                EntityConfigurationClaimsSet leafECClaims = new EntityConfigurationClaimsSet(
                        new JWTClaimsSet.Builder(mockLeafEC().getClaimsSet().toJWTClaimsSet())
                                .issuer("https://invalid-leaf.example.com")
                                .subject("https://invalid-leaf.example.com")
                                .build());
                EntityConfiguration leafEC = EntityConfiguration.sign(leafECClaims, OP_RSA_JWK);

                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = mockAnchorAboutLeafClaims();
                SubordinateStatement anchorStmtAboutLeaf = mockSS().claimsSet(anchorClaimsAboutLeaf)
                                                                   .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);

                try {
                        new TrustChain(leafEC, subordinateStatements);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
                }
        }


        @Test
        void constructorBrokenSubIssChainInSubordinateStatements()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = mockAnchorAboutLeafClaims();

                // Replace sub with another
                anchorClaimsAboutLeaf = new SubordinateStatementClaimsSet(
                        new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
                                .subject("https://invalid-subject.example.com")
                                .build());

                SubordinateStatement anchorStmtAboutLeaf = mockSS().claimsSet(anchorClaimsAboutLeaf)
                                                                   .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);

                try {
                        new TrustChain(leafEC, subordinateStatements);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
                }
        }


        @Test
        void constructorBrokenSubIssChainInTrustAnchorEC()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = mockAnchorAboutLeafClaims();
                SubordinateStatement anchorStmtAboutLeaf = mockSS().claimsSet(anchorClaimsAboutLeaf)
                                                                   .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);

                // Replace sub + iss with another
                EntityConfigurationClaimsSet anchorECClaims = new EntityConfigurationClaimsSet(
                        new JWTClaimsSet.Builder(mockAnchorEC().getClaimsSet().toJWTClaimsSet())
                                .issuer("https://invalid-ta.example.com")
                                .subject("https://invalid-ta.example.com")
                                .build());
                EntityConfiguration anchorEC = EntityConfiguration.sign(anchorECClaims, ANCHOR_RSA_JWK);

                try {
                        new TrustChain(leafEC, subordinateStatements, anchorEC);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
                }
        }


        @Test
        void constructorIllegalTrustAnchorConfig() {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);

                try {
                        new TrustChain(leafEC, subordinateStatements, leafEC); // leaf instead of anchor
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
                }
        }


        @Test
        void constructorTrustAnchorECMissingJWKSetRejected()
                throws Exception {

                EntityConfiguration leafEC = EntityConfiguration.sign(createClaimsSetForOP(), OP_RSA_JWK);
                EntityConfigurationClaimsSet template = createClaimsSetForAnchor();

                EntityConfigurationClaimsSet anchorClaims = new EntityConfigurationClaimsSet(
                        template.getSubjectEntityID(),
                        template.getIssueTime(),
                        template.getExpirationTime(),
                        null);

                EntityConfiguration anchorEC = EntityConfiguration.sign(anchorClaims, ANCHOR_RSA_JWK);

                // Chain validity is not checked when the trust anchor EC has no JWK set
                SubordinateStatement ss = SubordinateStatement.sign(
                        new SubordinateStatementClaimsSet(
                                new Issuer("https://example.com"),
                                new Subject("https://example.org"),
                                template.getIssueTime(),
                                template.getExpirationTime(),
                                OP_JWK_SET),
                        ANCHOR_RSA_JWK);

                try {
                        new TrustChain(leafEC, Collections.singletonList(ss), anchorEC);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals(
                                "Illegal trust chain: Invalid trust anchor entity configuration: Entity configuration claims set does not contain a JWK set",
                                e.getMessage());
                }
        }


        @Test
        void constructorWithIntermediateViolatedMaxPathLength() {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatementClaimsSet anchorClaimsAboutInt = mockAnchorAboutIntClaims();
                Constraints constraints = new Constraints(0);
                anchorClaimsAboutInt.setConstraints(constraints);
                SubordinateStatement anchorStmtAboutInt = mockSS().claimsSet(anchorClaimsAboutInt)
                                                                  .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);

                try {
                        new TrustChain(leafEC, subordinateStatements);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Violated max_path_length constraint", e.getMessage());
                }
        }


        @Test
        void constructorWithImmediateSuperiorMaxPathLengthZero()
                throws Exception {

                // Immediate superior of the leaf may set max_path_length=0 (no
                // intermediates between that superior and the leaf).
                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatementClaimsSet intClaimsAboutLeaf = mockIntAboutLeafClaims();
                intClaimsAboutLeaf.setConstraints(new Constraints(0));
                SubordinateStatement intStmtAboutLeaf = mockSS()
                        .claimsSet(intClaimsAboutLeaf)
                        .signingJWK(INTERMEDIATE_RSA_JWK)
                        .build();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                TrustChain trustChain = new TrustChain(
                        leafEC,
                        Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt));

                assertEquals(2, trustChain.getSubordinateStatements().size());
                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());
        }


        @Test
        void constructorWithMaxPathLengthSkipsStatementsWithoutConstraints()
                throws Exception {

                // Statements without constraints must still advance the path-length
                // counter so a later superior sees the correct intermediate count.
                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatementClaimsSet anchorClaimsAboutInt = mockAnchorAboutIntClaims();
                anchorClaimsAboutInt.setConstraints(new Constraints(1));
                SubordinateStatement anchorStmtAboutInt = mockSS()
                        .claimsSet(anchorClaimsAboutInt)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .build();

                TrustChain trustChain = new TrustChain(
                        leafEC,
                        Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt));

                assertEquals(2, trustChain.getSubordinateStatements().size());
        }


        @Test
        void constructorWithIntermediateViolatedEntityTypeConstraint() {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatementClaimsSet anchorClaimsAboutInt = mockAnchorAboutIntClaims();
                AllowedEntityTypes entityTypeConstraint = new AllowedEntityTypes(
                        Collections.singleton(EntityType.OAUTH_RESOURCE));
                Constraints constraints = new Constraints(-1, null, entityTypeConstraint);
                anchorClaimsAboutInt.setConstraints(constraints);
                SubordinateStatement anchorStmtAboutInt = mockSS().claimsSet(anchorClaimsAboutInt)
                                                                  .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);

                try {
                        new TrustChain(leafEC, subordinateStatements);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Violated allowed_entity_types constraint", e.getMessage());
                }
        }


        @Test
        void verifySignatureInvalidLeafSignature()
                throws Exception {

                EntityStatementClaimsSet leafClaims = createClaimsSetForOP();

                RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(OP_RSA_JWK.getKeyID()).generate();

                SignedJWT leafJWT = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(EntityStatement.JOSE_OBJECT_TYPE)
                                .keyID(invalidKey.getKeyID())
                                .build(),
                        leafClaims.toJWTClaimsSet());
                leafJWT.sign(new RSASSASigner(invalidKey));

                EntityConfiguration leafEC = EntityConfiguration.parse(leafJWT);

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                try {
                        trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Invalid subject entity configuration: JWT rejected: Invalid signature",
                                     e.getMessage());
                }
        }


        @Test
        void verifySignatureInvalidAnchorSignature()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = mockAnchorAboutLeafClaims();

                RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(ANCHOR_RSA_JWK.getKeyID()).generate();

                SignedJWT anchorJWT = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(EntityStatement.JOSE_OBJECT_TYPE)
                                .keyID(invalidKey.getKeyID())
                                .build(),
                        anchorClaimsAboutLeaf.toJWTClaimsSet());
                anchorJWT.sign(new RSASSASigner(invalidKey));

                SubordinateStatement anchorStmtAboutLeaf = SubordinateStatement.parse(anchorJWT);

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                try {
                        trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Invalid subordinate statement from https://federation.example.com: JWT rejected: Invalid signature",
                                     e.getMessage());
                }
        }


        @Test
        void verifySignatureInvalidAnchorConfigSignature()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                EntityStatementClaimsSet anchorClaims = createClaimsSetForAnchor();
                RSAKey invalidKey = new RSAKeyGenerator(2048).keyID(ANCHOR_RSA_JWK.getKeyID()).generate();
                SignedJWT anchorJWT = new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256)
                                .type(EntityStatement.JOSE_OBJECT_TYPE)
                                .keyID(invalidKey.getKeyID())
                                .build(),
                        anchorClaims.toJWTClaimsSet());
                anchorJWT.sign(new RSASSASigner(invalidKey));
                EntityConfiguration anchorEC = EntityConfiguration.parse(anchorJWT);

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);

                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);

                try {
                        trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Invalid trust anchor entity configuration: JWT rejected: Invalid signature",
                                     e.getMessage());
                }
        }


        @Test
        void verifySignatureAnchorKeyNotFoundInItsConfig()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                RSAKey newAnchorKey = new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate();
                EntityConfigurationClaimsSet anchorClaims = createClaimsSetForAnchor();
                anchorClaims = new EntityConfigurationClaimsSet(
                        anchorClaims.getSubject(),
                        anchorClaims.getIssueTime(),
                        anchorClaims.getExpirationTime(),
                        new JWKSet(newAnchorKey).toPublicJWKSet());
                anchorClaims.setMetadata(EntityType.FEDERATION_ENTITY, ANCHOR_METADATA.toJSONObject());
                EntityConfiguration anchorEC = EntityConfiguration.sign(anchorClaims, newAnchorKey);

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);

                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements, anchorEC);

                try {
                        trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Signing JWK with thumbprint "
                                             + ANCHOR_RSA_JWK.computeThumbprint()
                                             + " not found in trust anchor entity configuration", e.getMessage());
                }
        }


        // Anchor -> OP
        @Test
        void minimalSigningJWKNotRegisteredWithAnchor()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = mockAnchorAboutLeafClaims();
                // Replace the signing JWK with some other key
                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder(anchorClaimsAboutLeaf.toJWTClaimsSet())
                        .claim(EntityStatementClaimsSet.JWKS_CLAIM_NAME, new JWKSet(new RSAKeyGenerator(2048)
                                                                                            .keyIDFromThumbprint(true)
                                                                                            .keyUse(KeyUse.SIGNATURE)
                                                                                            .generate()).toJSONObject())
                        .build();
                anchorClaimsAboutLeaf = new SubordinateStatementClaimsSet(jwtClaimsSet);

                SubordinateStatement anchorStmtAboutLeaf = mockSS().claimsSet(anchorClaimsAboutLeaf)
                                                                   .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                try {
                        trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Signing JWK with thumbprint "
                                             + OP_RSA_JWK.computeThumbprint()
                                             + " not found in subordinate statement issued by https://federation.example.com",
                                     e.getMessage());
                }
        }


        @Test
        void resolveMetadataPolicySimple()
                throws Exception {

                // Leaf OP self
                EntityConfiguration leafEC = mockLeafEC();

                // Anchor about OP
                SubordinateStatementClaimsSet anchorClaimsAboutLeaf = mockAnchorAboutLeafClaims();

                DefaultOperator defaultOp = new DefaultOperator();
                defaultOp.configure(Collections.singletonList("ES256"));
                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
                MetadataParameterPolicy idTokenJWSAlgSupportPolicy = new MetadataParameterPolicy(
                        "id_token_signing_alg_values_supported", Arrays.asList(defaultOp, subsetOf));
                MetadataPolicy opMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgSupportPolicy));

                defaultOp = new DefaultOperator();
                defaultOp.configure("ES256");
                OneOfOperator oneOf = new OneOfOperator();
                oneOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
                MetadataParameterPolicy idTokenJWSAlgPolicy = new MetadataParameterPolicy(
                        "id_token_signed_response_alg", Arrays.asList(defaultOp, oneOf));
                MetadataPolicy rpMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgPolicy));

                JSONObject metadataPolicyJSONObject = new JSONObject();
                metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());
                metadataPolicyJSONObject.put("openid_relying_party", rpMetadataPolicy.toJSONObject());

                // "metadata_policy": {
                // "openid_provider": {
                // "id_token_signing_alg_values_supported": {
                // "default": [
                // "ES256"
                // ],
                // "subset_of": [
                // "ES256",
                // "ES384",
                // "ES512"
                // ]
                // }
                // },
                // "openid_relying_party": {
                // "id_token_signed_response_alg": {
                // "default": "ES256",
                // "one_of": [
                // "ES256",
                // "ES384",
                // "ES512"
                // ]
                // }
                // }
                // },

                anchorClaimsAboutLeaf.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                               metadataPolicyJSONObject);
                SubordinateStatement anchorStmtAboutLeaf = mockSS().claimsSet(anchorClaimsAboutLeaf)
                                                                   .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertEquals(opMetadataPolicy.toJSONObject(),
                             trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());
                assertEquals(rpMetadataPolicy.toJSONObject(),
                             trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).toJSONObject());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.FEDERATION_ENTITY).toJSONObject().isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_AUTHORIZATION_SERVER).toJSONObject()
                                     .isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_CLIENT).toJSONObject().isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_RESOURCE).toJSONObject().isEmpty());
        }


        @Test
        void resolveMetadataPolicyWithIntermediate()
                throws Exception {

                // Leaf OP about self
                EntityConfiguration leafEC = mockLeafEC();

                // Intermediate about OP
                SubordinateStatementClaimsSet intClaimsAboutLeaf = mockIntAboutLeafClaims();

                DefaultOperator defaultOp = new DefaultOperator();
                defaultOp.configure(Collections.singletonList("ES256"));
                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
                MetadataParameterPolicy idTokenJWSAlgSupportPolicy = new MetadataParameterPolicy(
                        "id_token_signing_alg_values_supported", Arrays.asList(defaultOp, subsetOf));
                MetadataPolicy opMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgSupportPolicy));

                defaultOp = new DefaultOperator();
                defaultOp.configure("ES256");
                OneOfOperator oneOf = new OneOfOperator();
                oneOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
                MetadataParameterPolicy idTokenJWSAlgPolicy = new MetadataParameterPolicy(
                        "id_token_signed_response_alg", Arrays.asList(defaultOp, oneOf));
                MetadataPolicy rpMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgPolicy));

                JSONObject metadataPolicyJSONObject = new JSONObject();
                metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());
                metadataPolicyJSONObject.put("openid_relying_party", rpMetadataPolicy.toJSONObject());

                // "metadata_policy": {
                // "openid_provider": {
                // "id_token_signing_alg_values_supported": {
                // "default": [
                // "ES256"
                // ],
                // "subset_of": [
                // "ES256",
                // "ES384",
                // "ES512"
                // ]
                // }
                // },
                // "openid_relying_party": {
                // "id_token_signed_response_alg": {
                // "default": "ES256",
                // "one_of": [
                // "ES256",
                // "ES384",
                // "ES512"
                // ]
                // }
                // }
                // },

                intClaimsAboutLeaf.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                            metadataPolicyJSONObject);

                SubordinateStatement intStmtAboutLeaf = mockSS().claimsSet(intClaimsAboutLeaf)
                                                                .signingJWK(INTERMEDIATE_RSA_JWK).build();

                SubordinateStatementClaimsSet anchorClaimsAboutInt = mockAnchorAboutIntClaims();

                AddOperator add = new AddOperator();
                add.configure(Collections.singletonList("support@federation.example.com"));
                MetadataParameterPolicy contactsPolicy = new MetadataParameterPolicy("contacts", add);
                opMetadataPolicy = new MetadataPolicy(Collections.singleton(contactsPolicy));

                metadataPolicyJSONObject = new JSONObject();
                metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());

                // {
                // "openid_provider": {
                // "contacts": {
                // "add": ["support@federation.example.com"]
                // }
                // }
                // }

                anchorClaimsAboutInt.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                              metadataPolicyJSONObject);

                SubordinateStatement anchorStmtAboutInt = mockSS().claimsSet(anchorClaimsAboutInt)
                                                                  .signingJWK(ANCHOR_RSA_JWK).build();

                List<SubordinateStatement> subordinateStatements = Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                assertEquals(leafEC, trustChain.getSubjectEntityConfiguration());
                assertEquals(subordinateStatements, trustChain.getSubordinateStatements());

                assertEquals(ANCHOR_ID, trustChain.getTrustAnchorEntityID());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                String expectedCombinedOPMetadataPolicyJSON = "{" +
                        "  \"id_token_signing_alg_values_supported\": {" +
                        "    \"default\": [" +
                        "      \"ES256\"" +
                        "    ]," +
                        "    \"subset_of\": [" +
                        "      \"ES256\"," +
                        "      \"ES384\"," +
                        "      \"ES512\"" +
                        "    ]" +
                        "  }," +
                        "  \"contacts\": {" +
                        "    \"add\": [\"support@federation.example.com\"]" +
                        "  }" +
                        "}";

                assertEquals(JSONObjectUtils.parse(expectedCombinedOPMetadataPolicyJSON),
                             trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());
                assertEquals(rpMetadataPolicy.toJSONObject(),
                             trustChain.resolveMetadataPolicy(EntityType.OPENID_RELYING_PARTY).toJSONObject());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.FEDERATION_ENTITY).toJSONObject().isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_AUTHORIZATION_SERVER).toJSONObject()
                                     .isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_CLIENT).toJSONObject().isEmpty());
                assertTrue(trustChain.resolveMetadataPolicy(EntityType.OAUTH_RESOURCE).toJSONObject().isEmpty());
        }


        @Test
        void parseJWTsNull()
                throws Exception {
                assertThrows(NullPointerException.class, ()->

                        TrustChain.parse(null));
        }


        @Test
        void parseSerializedJWTsNull()
                throws Exception {
                assertThrows(NullPointerException.class, ()->

                        TrustChain.parseSerialized(null));
        }


        @Test
        void parseJWTsEmpty()
                throws Exception {
                try {
                        TrustChain.parse(Collections.emptyList());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal trust chain: There must be at least 2 statement JWTs", e.getMessage());
                }
        }


        @Test
        void parseJWTsEntityConfigOnly()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                try {
                        TrustChain.parse(Collections.singletonList(leafEC.getSignedJWT()));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal trust chain: There must be at least 2 statement JWTs", e.getMessage());
                }
        }


        @Test
        void parseSerializedJWTsIllegalJWTs()
                throws Exception {

                try {
                        TrustChain.parseSerialized(Arrays.asList("abc.def.ghi", "111.222.333"));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid JWT in trust chain: Invalid JWS header: Invalid JSON object",
                                     e.getMessage());
                }
        }


        @Test
        void parseJWTsIllegalOrderOfStatementsLeafNotFirst()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                try {
                        TrustChain.parseSerialized(Arrays.asList(
                                anchorStmtAboutInt.getSignedJWT().serialize(),
                                intStmtAboutLeaf.getSignedJWT().serialize(),
                                leafEC.getSignedJWT().serialize()));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal trust chain: Illegal entity configuration: Entity configuration iss must be equal to sub",
                                     e.getMessage());
                }
        }


        @Test
        void parseJWTsIllegalOrderOfStatementsSuperiorChainBroken()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatementClaimsSet anchorClaimsAboutInt = (SubordinateStatementClaimsSet)createClaimsSetForIntermediate(
                        new Issuer(INTERMEDIATE_ID), new Subject("https://xxx.exmaple.com"), false);
                SubordinateStatement anchorStmtAboutInt = mockSS().claimsSet(anchorClaimsAboutInt)
                                                                  .signingJWK(ANCHOR_RSA_JWK).build();

                try {
                        TrustChain.parseSerialized(Arrays.asList(
                                leafEC.getSignedJWT().serialize(),
                                anchorStmtAboutInt.getSignedJWT().serialize(),
                                intStmtAboutLeaf.getSignedJWT().serialize()));
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
                }
        }


        @Test
        void parseJWTsIllegalOrderOfStatementsIllegalAnchorConfig()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                try {
                        TrustChain.parseSerialized(Arrays.asList(
                                leafEC.getSignedJWT().serialize(),
                                anchorStmtAboutInt.getSignedJWT().serialize(),
                                intStmtAboutLeaf.getSignedJWT().serialize(),
                                intStmtAboutLeaf.getSignedJWT().serialize() // repeat
                        ));
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Broken subject - issuer chain", e.getMessage());
                }
        }


        @Test
        void parseSerializedJWTsIgnoreNullsInList()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                TrustChain trustChain = TrustChain.parseSerialized(Arrays.asList(
                        leafEC.getSignedJWT().serialize(),
                        null,
                        intStmtAboutLeaf.getSignedJWT().serialize(),
                        null,
                        anchorStmtAboutInt.getSignedJWT().serialize()));

                assertEquals(2, trustChain.length());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        @Test
        void parseJWTsIgnoreNullsInList()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement intStmtAboutLeaf = mockIntAboutLeaf();

                SubordinateStatement anchorStmtAboutInt = mockAnchorAboutInt();

                TrustChain trustChain = TrustChain.parse(Arrays.asList(
                        leafEC.getSignedJWT(),
                        null,
                        intStmtAboutLeaf.getSignedJWT(),
                        null,
                        anchorStmtAboutInt.getSignedJWT()));

                assertEquals(2, trustChain.length());

                trustChain.verifySignatures(ANCHOR_JWK_SET, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
        }


        @Test
        void isWithinValidityWindow()
                throws Exception {

                Date now = DateUtils.nowWithSecondsPrecision();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                // Anchor -> Intermediate -> OP; each statement:
                // "iat": <now>,
                // "exp": <now + 60>,

                EntityConfiguration leafEC = mockLeafEC(iat, exp, false);
                SubordinateStatement intStmtAboutLeaf = mockSS()
                        .issuer(INTERMEDIATE_ID)
                        .subject(OP_ID)
                        .signingJWK(INTERMEDIATE_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .iat(iat)
                        .exp(exp)
                        .build();
                SubordinateStatement anchorStmtAboutInt = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(INTERMEDIATE_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(INTERMEDIATE_JWK_SET)
                        .iat(iat)
                        .exp(exp)
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt));

                Date withinWindow = DateUtils.fromSecondsSinceEpoch(nowTS + 30);
                Date beforeIat = DateUtils.fromSecondsSinceEpoch(nowTS - 1);
                Date afterExp = DateUtils.fromSecondsSinceEpoch(nowTS + 61);

                assertTrue(trustChain.isWithinValidityWindow(withinWindow));
                assertFalse(trustChain.isWithinValidityWindow(beforeIat));
                assertFalse(trustChain.isWithinValidityWindow(afterExp));

                // Intermediate statement expires sooner than leaf and anchor
                Date intExp = DateUtils.fromSecondsSinceEpoch(nowTS + 20);
                intStmtAboutLeaf = mockSS()
                        .issuer(INTERMEDIATE_ID)
                        .subject(OP_ID)
                        .signingJWK(INTERMEDIATE_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .iat(iat)
                        .exp(intExp)
                        .build();
                trustChain = new TrustChain(leafEC, Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt));

                assertTrue(trustChain.isWithinValidityWindow(DateUtils.fromSecondsSinceEpoch(nowTS + 15)));
                assertFalse(trustChain.isWithinValidityWindow(DateUtils.fromSecondsSinceEpoch(nowTS + 25)));
        }


        @Test
        void resolveMetadata()
                throws Exception {

                // Leaf entity configuration:
                // "metadata": {
                // "openid_provider": { ... }
                // },

                EntityConfiguration leafEC = mockLeafEC(true);
                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));

                JSONObject expected = new JSONObject();
                expected.putAll(leafEC.getClaimsSet().getMetadata(EntityType.OPENID_PROVIDER));

                assertEquals(expected, trustChain.resolveMetadata(EntityType.OPENID_PROVIDER));
                assertNull(trustChain.resolveMetadata(EntityType.OAUTH_CLIENT));
        }


        @Test
        void resolveMetadataWithImmediateSuperiorMetadata()
                throws Exception {

                // Leaf entity configuration:
                // "metadata": {
                // "openid_provider": { ... }
                // },
                // Anchor subordinate statement about leaf:
                // "metadata": {
                // "openid_provider": { ... }
                // },
                // resolveMetadata() merges both into one JSONObject

                EntityConfiguration leafEC = mockLeafEC(true);
                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .customize(claims->claims.setMetadata(EntityType.OPENID_PROVIDER,
                                                              OP_METADATA.toJSONObject()))
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));

                JSONObject expected = new JSONObject();
                expected.putAll(leafEC.getClaimsSet().getMetadata(EntityType.OPENID_PROVIDER));
                expected.putAll(anchorStmtAboutLeaf.getClaimsSet().getMetadata(EntityType.OPENID_PROVIDER));

                assertEquals(expected, trustChain.resolveMetadata(EntityType.OPENID_PROVIDER));
        }


        @Test
        void resolveMetadataWithImmediateSuperiorMetadataOverwritesECMetadata()
                throws Exception {

                // Leaf entity configuration:
                // "metadata": {
                // "openid_provider": {
                // "op_policy_uri": "https://idp.example.com/some/other/policy.html"
                // }
                // },
                // Anchor subordinate statement about leaf:
                // "metadata": {
                // "openid_provider": {
                // "op_policy_uri": "https://idp.example.com/policy.html"
                // }
                // },
                // resolveMetadata() merges both; the immediate superior SS value takes
                // precedence

                JSONObject ecOpMetadata = new JSONObject();
                ecOpMetadata.putAll(OP_METADATA.toJSONObject());
                ecOpMetadata.put("op_policy_uri", "https://idp.example.com/some/other/policy.html");

                JSONObject ssOpMetadata = new JSONObject();
                ssOpMetadata.putAll(OP_METADATA.toJSONObject());
                ssOpMetadata.put("op_policy_uri", "https://idp.example.com/policy.html");

                EntityConfigurationClaimsSet leafClaims = createClaimsSetForOP();
                leafClaims.setMetadata(EntityType.OPENID_PROVIDER, ecOpMetadata);
                EntityConfiguration leafEC = EntityConfiguration.sign(leafClaims, OP_RSA_JWK);

                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .customize(claims->claims.setMetadata(EntityType.OPENID_PROVIDER, ssOpMetadata))
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));

                Iterator<EntityStatement> it = trustChain.iteratorFromSubject();
                assertEquals(leafEC, it.next());
                assertEquals(anchorStmtAboutLeaf, it.next());
                assertNull(it.next());

                JSONObject expected = new JSONObject();
                expected.putAll(ecOpMetadata);
                expected.putAll(ssOpMetadata);

                assertEquals(expected, trustChain.resolveMetadata(EntityType.OPENID_PROVIDER));
        }


        @Test
        void getCriticalMetadataPolicyExtensions()
                throws Exception {

                Set<OperatorName> critOperators = new HashSet<>(
                        Collections.singletonList(new OperatorName("x_custom")));

                // Anchor subordinate statement about leaf:
                // "metadata_policy_crit": [
                // "x_custom"
                // ],

                EntityConfiguration leafEC = mockLeafEC();
                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .customize(claims->claims.setCriticalMetadataPolicyExtensions(critOperators))
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));

                assertEquals(critOperators, trustChain.getCriticalMetadataPolicyExtensions());
        }


        @Test
        void resolveMetadataPolicySupportedOperatorMarkedAsCritical()
                throws Exception {

                DefaultOperator defaultOp = new DefaultOperator();
                defaultOp.configure(Collections.singletonList("ES256"));
                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
                MetadataParameterPolicy idTokenJWSAlgSupportPolicy = new MetadataParameterPolicy(
                        "id_token_signing_alg_values_supported", Arrays.asList(defaultOp, subsetOf));
                MetadataPolicy opMetadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgSupportPolicy));

                JSONObject metadataPolicyJSONObject = new JSONObject();
                metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());

                // "metadata_policy": {
                // "openid_provider": {
                // "id_token_signing_alg_values_supported": {
                // "default": [
                // "ES256"
                // ],
                // "subset_of": [
                // "ES256",
                // "ES384",
                // "ES512"
                // ]
                // }
                // }
                // },
                // "metadata_policy_crit": [
                // "subset_of"
                // ],

                EntityConfiguration leafEC = mockLeafEC();
                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .customize(claims->{
                                claims.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                                metadataPolicyJSONObject);
                                claims.setCriticalMetadataPolicyExtensions(new HashSet<>(
                                        Collections.singletonList(SubsetOfOperator.NAME)));
                        })
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));

                assertEquals(opMetadataPolicy.toJSONObject(),
                             trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());
        }


        @Test
        void resolveMetadataPolicyUnsupportedOperatorMarkedAsCritical()
                throws Exception {

                DefaultOperator defaultOp = new DefaultOperator();
                defaultOp.configure(Collections.singletonList("ES256"));
                SubsetOfOperator subsetOf = new SubsetOfOperator();
                subsetOf.configure(Arrays.asList("ES256", "ES384", "ES512"));
                MetadataParameterPolicy idTokenJWSAlgSupportPolicy = new MetadataParameterPolicy(
                        "id_token_signing_alg_values_supported", Arrays.asList(defaultOp, subsetOf));

                GTEOperator gte = new GTEOperator();
                gte.configure(Instant.now().minus(30, ChronoUnit.DAYS).getEpochSecond());
                MetadataParameterPolicy iatPolicy = new MetadataParameterPolicy("iat", gte);

                MetadataPolicy opMetadataPolicy = new MetadataPolicy(
                        Arrays.asList(idTokenJWSAlgSupportPolicy, iatPolicy));

                JSONObject metadataPolicyJSONObject = new JSONObject();
                metadataPolicyJSONObject.put("openid_provider", opMetadataPolicy.toJSONObject());

                // "metadata_policy": {
                // "openid_provider": {
                // "id_token_signing_alg_values_supported": {
                // "default": [
                // "ES256"
                // ],
                // "subset_of": [
                // "ES256",
                // "ES384",
                // "ES512"
                // ]
                // },
                // "iat: {
                // "gte": 1781710
                // }
                // }
                // },
                // "metadata_policy_crit": [
                // "gte"
                // ],

                EntityConfiguration leafEC = mockLeafEC();
                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .customize(claims->{
                                claims.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                                metadataPolicyJSONObject);
                                claims.setCriticalMetadataPolicyExtensions(
                                        new HashSet<>(Collections.singletonList(GTEOperator.NAME)));
                        })
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));

                try {
                        trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unsupported critical policy operator: gte", e.getMessage());
                }
        }


        @Test
        void resolveMetadataPolicyUnsupportedOperatorMarkedAsCriticalEdgeCaseSchemaParsesOperatorButDoesNotAdvertiseIt()
                throws Exception {

                final OperatorSchema schemaThatParsesGTEButDoesNotAdvertiseIt = new OperatorSchema() {
                        @Override
                        public List<OperatorName> processingOrder() {
                                return StandardOperators.INSTANCE.processingOrder();
                        }


                        @Override
                        public Operator createForName(final OperatorName name) {

                                if (GTEOperator.NAME.equals(name)) {
                                        return new GTEOperator();
                                }

                                return StandardOperators.INSTANCE.createForName(name);
                        }


                        @Override
                        public Set<Pair<OperatorName, OperatorName>> unconditionalCombinations() {
                                return StandardOperators.INSTANCE.unconditionalCombinations();
                        }


                        @Override
                        public Set<ConditionalCombination> conditionalCombinations() {
                                return StandardOperators.INSTANCE.conditionalCombinations();
                        }
                };

                JSONObject iatPolicyJSONObject = new JSONObject();
                iatPolicyJSONObject.put("gte", DateUtils.toSecondsSinceEpoch(new Date()) - 60);

                JSONObject opPolicyJSONObject = new JSONObject();
                opPolicyJSONObject.put("iat", iatPolicyJSONObject);

                JSONObject metadataPolicyJSONObject = new JSONObject();
                metadataPolicyJSONObject.put("openid_provider", opPolicyJSONObject);

                EntityConfiguration leafEC = mockLeafEC();
                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .customize(claims->{
                                claims.setClaim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                                metadataPolicyJSONObject);
                                claims.setCriticalMetadataPolicyExtensions(
                                        Collections.singleton(GTEOperator.NAME));
                        })
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));

                try {
                        trustChain.resolveMetadataPolicy(EntityType.OPENID_PROVIDER,
                                                         schemaThatParsesGTEButDoesNotAdvertiseIt);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Metadata policy with unsupported metadata_policy_crit operator", e.getMessage());
                }
        }


        @Test
        void constructorViolatedNamingConstraints() {

                NamingConstraints namingConstraints = new NamingConstraints(
                        Collections.singletonList(new EntityIDExactMatch(INTERMEDIATE_ID)),
                        null);

                // Intermediate subordinate statement about leaf:
                // "constraints": {
                // "naming_constraints": {
                // "permitted": [
                // "https://some-org.example.com"
                // ]
                // }
                // },
                // Leaf OP (https://op.c2id.com) is not in permitted list -> constructor rejects
                // chain

                EntityConfiguration leafEC = mockLeafEC();
                SubordinateStatement intStmtAboutLeaf = mockSS()
                        .issuer(INTERMEDIATE_ID)
                        .subject(OP_ID)
                        .signingJWK(INTERMEDIATE_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .customize(claims->claims
                                .setConstraints(new Constraints(-1, namingConstraints, null)))
                        .build();
                SubordinateStatement anchorStmtAboutInt = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(INTERMEDIATE_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(INTERMEDIATE_JWK_SET)
                        .build();

                try {
                        new TrustChain(leafEC, Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt));
                        fail();
                } catch (InvalidTrustChainException e) {
                        assertEquals("Illegal trust chain: Violated naming_constraints constraint", e.getMessage());
                }
        }


        @Test
        void iteratorFromSubjectRemoveUnsupported()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();
                SubordinateStatement anchorStmtAboutLeaf = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(OP_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .build();
                TrustChain trustChain = new TrustChain(leafEC, Collections.singletonList(anchorStmtAboutLeaf));
                Iterator<EntityStatement> it = trustChain.iteratorFromSubject();

                try {
                        it.remove();
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void resolveExpirationTimeCached()
                throws Exception {

                Date now = DateUtils.nowWithSecondsPrecision();
                long nowTS = DateUtils.toSecondsSinceEpoch(now);
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS);
                Date leafExp = DateUtils.fromSecondsSinceEpoch(nowTS + 30);
                Date nearestExp = DateUtils.fromSecondsSinceEpoch(nowTS + 10);
                Date anchorExp = DateUtils.fromSecondsSinceEpoch(nowTS + 60);

                // Anchor -> Intermediate -> OP:
                // Leaf: "iat": <now>, "exp": <now + 30>,
                // Int->OP: "iat": <now>, "exp": <now + 10>, // nearest
                // Anchor: "iat": <now>, "exp": <now + 60>,
                // resolveExpirationTime() returns the nearest exp and caches the result

                EntityConfiguration leafEC = mockLeafEC(iat, leafExp, false);
                SubordinateStatement intStmtAboutLeaf = mockSS()
                        .issuer(INTERMEDIATE_ID)
                        .subject(OP_ID)
                        .signingJWK(INTERMEDIATE_RSA_JWK)
                        .subjectJwks(OP_JWK_SET)
                        .iat(iat)
                        .exp(nearestExp)
                        .build();
                SubordinateStatement anchorStmtAboutInt = mockSS()
                        .issuer(ANCHOR_ID)
                        .subject(INTERMEDIATE_ID)
                        .signingJWK(ANCHOR_RSA_JWK)
                        .subjectJwks(INTERMEDIATE_JWK_SET)
                        .iat(iat)
                        .exp(anchorExp)
                        .build();

                TrustChain trustChain = new TrustChain(leafEC, Arrays.asList(intStmtAboutLeaf, anchorStmtAboutInt));

                assertEquals(nearestExp, trustChain.resolveExpirationTime());
                assertEquals(nearestExp, trustChain.resolveExpirationTime());
        }


        @Test
        void immutableGetSubordinateStatements()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                try {
                        trustChain.getSubordinateStatements().clear();
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void preventMutationOfResolvedExpDate()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                List<SubordinateStatement> subordinateStatements = Collections.singletonList(anchorStmtAboutLeaf);
                TrustChain trustChain = new TrustChain(leafEC, subordinateStatements);

                Date exp = trustChain.resolveExpirationTime();

                trustChain.resolveExpirationTime().setTime(0);

                assertEquals(exp, trustChain.resolveExpirationTime());
        }


        @Test
        void rejectNullItemsInSubordinateStatementsList()
                throws Exception {

                EntityConfiguration leafEC = mockLeafEC();

                SubordinateStatement anchorStmtAboutLeaf = mockAnchorAboutLeaf();

                try {
                        new TrustChain(leafEC, Arrays.asList(anchorStmtAboutLeaf, null));
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The collection must not contain null items", e.getMessage());
                }

        }
}
