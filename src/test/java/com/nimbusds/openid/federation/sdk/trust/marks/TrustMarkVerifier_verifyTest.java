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

package com.nimbusds.openid.federation.sdk.trust.marks;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.cache.Cache;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import com.nimbusds.openid.federation.sdk.trust.InvalidTrustChainException;
import com.nimbusds.openid.federation.sdk.trust.ResolveException;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;


class TrustMarkVerifier_verifyTest {


        private static final RSAKey ANCHOR_JWK;


        private static final JWKSet ANCHOR_JWK_SET;


        private static final RSAKey LEAF_JWK;


        private static final JWKSet LEAF_JWK_SET;


        private static final RSAKey EXTERNAL_ISSUER_JWK;


        private static final JWKSet EXTERNAL_ISSUER_JWK_SET;


        private static final RSAKey WRONG_TM_SIGNING_JWK;


        private static final ECKey TM_ES256_JWK;


        private static final JWKSet TM_ES256_JWK_SET;


        private static final EntityID ANCHOR_ID = new EntityID("https://federation.com");


        private static final EntityID LEAF_ID = new EntityID("https://leaf.example.com");


        private static final EntityID EXTERNAL_ISSUER_ID = new EntityID("https://tm-issuer.example.com");


        private static final TrustMarkType TM_TYPE = new TrustMarkType("https://refeds.org/sirtfi");


        private static final TrustMarkType OTHER_TM_TYPE = new TrustMarkType("https://refeds.org/other");


        static {
                try {
                        ANCHOR_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("a1")
                                .generate();
                        ANCHOR_JWK_SET = new JWKSet(ANCHOR_JWK.toPublicJWK());

                        LEAF_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("l1")
                                .generate();
                        LEAF_JWK_SET = new JWKSet(LEAF_JWK.toPublicJWK());

                        EXTERNAL_ISSUER_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("i1")
                                .generate();
                        EXTERNAL_ISSUER_JWK_SET = new JWKSet(EXTERNAL_ISSUER_JWK.toPublicJWK());

                        WRONG_TM_SIGNING_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("w1")
                                .generate();

                        TM_ES256_JWK = new ECKeyGenerator(com.nimbusds.jose.jwk.Curve.P_256)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("es1")
                                .generate();
                        TM_ES256_JWK_SET = new JWKSet(TM_ES256_JWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        private static EntityConfigurationBuilder mockEC(final EntityID entityID) {

                return new EntityConfigurationBuilder(entityID);
        }


        private static SubordinateStatementBuilder mockSS(final EntityID issuer,
                                                          final EntityID subject) {

                return new SubordinateStatementBuilder(issuer, subject);
        }


        private static final class EntityConfigurationBuilder {


                private final EntityID entityID;


                private RSAKey signingJWK;


                private JWKSet jwks;


                private long issuedAtOffsetSeconds;


                private long expirationOffsetSeconds = 3600;


                private List<TrustMarkEntry> trustMarks;


                private Map<TrustMarkType, List<EntityID>> trustMarkIssuers;


                private List<EntityID> authorityHints;


                private boolean fetchEndpoint;


                private EntityConfigurationBuilder(final EntityID entityID) {

                        this.entityID = entityID;
                }


                EntityConfigurationBuilder signingJWK(final RSAKey signingJWK) {
                        this.signingJWK = signingJWK;
                        return this;
                }


                EntityConfigurationBuilder jwks(final JWKSet jwks) {
                        this.jwks = jwks;
                        return this;
                }


                EntityConfigurationBuilder issuedAtOffsetSeconds(final long issuedAtOffsetSeconds) {
                        this.issuedAtOffsetSeconds = issuedAtOffsetSeconds;
                        return this;
                }


                EntityConfigurationBuilder expirationOffsetSeconds(final long expirationOffsetSeconds) {
                        this.expirationOffsetSeconds = expirationOffsetSeconds;
                        return this;
                }


                EntityConfigurationBuilder trustMarks(final List<TrustMarkEntry> trustMarks) {
                        this.trustMarks = trustMarks;
                        return this;
                }


                EntityConfigurationBuilder trustMarkIssuers(final Map<TrustMarkType, List<EntityID>> trustMarkIssuers) {
                        this.trustMarkIssuers = trustMarkIssuers;
                        return this;
                }


                EntityConfigurationBuilder authorityHints(final EntityID... authorityHints) {
                        this.authorityHints = Arrays.asList(authorityHints);
                        return this;
                }


                EntityConfigurationBuilder fetchEndpoint() {
                        this.fetchEndpoint = true;
                        return this;
                }


                EntityConfiguration build() {

                        if (signingJWK == null || jwks == null) {
                                throw new IllegalStateException("signingJWK and jwks must be set");
                        }

                        long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                        EntityConfigurationClaimsSet claims = new EntityConfigurationClaimsSet(
                                entityID,
                                DateUtils.fromSecondsSinceEpoch(nowTS + issuedAtOffsetSeconds),
                                DateUtils.fromSecondsSinceEpoch(nowTS + expirationOffsetSeconds),
                                jwks.toPublicJWKSet());

                        if (trustMarks != null) {
                                claims.setTrustMarks(trustMarks);
                        }

                        if (trustMarkIssuers != null) {
                                claims.setTrustMarkIssuers(trustMarkIssuers);
                        }

                        if (authorityHints != null) {
                                claims.setAuthorityHints(authorityHints);
                        }

                        if (fetchEndpoint) {
                                FederationEntityMetadata metadata = new FederationEntityMetadata();
                                metadata.setFetchEndpointURI(
                                        URI.create(entityID.getValue() + "/fetch"));
                                claims.setMetadata(
                                        EntityType.FEDERATION_ENTITY,
                                        metadata.toJSONObject());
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


                private Constraints constraints;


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


                SubordinateStatementBuilder constraints(final Constraints constraints) {
                        this.constraints = constraints;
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

                        if (constraints != null) {
                                claims.setConstraints(constraints);
                        }

                        try {
                                return SubordinateStatement.sign(claims, signingJWK);
                        } catch (JOSEException e) {
                                throw new RuntimeException(e);
                        }
                }
        }


        private static final class TestCache implements Cache<EntityID, EntityConfiguration> {


                private static final class Entry {


                        private final EntityConfiguration value;


                        private final Date instantExp;


                        private Entry(final EntityConfiguration value, final Date instantExp) {
                                this.value = value;
                                this.instantExp = instantExp;
                        }
                }


                private final Map<EntityID, Entry> entries = new HashMap<>();


                @Override
                public EntityConfiguration get(final EntityID key) {
                        Entry entry = entries.get(key);
                        if (entry == null) {
                                return null;
                        }
                        if (new Date().after(entry.instantExp)) {
                                return null;
                        }
                        return entry.value;
                }


                @Override
                public void put(final EntityID key,
                                final EntityConfiguration value,
                                final Date instantExp) {
                        entries.put(key, new Entry(value, instantExp));
                }
        }


        private static Map<TrustMarkType, List<EntityID>> trustMarkIssuersClaim(final EntityID... issuers) {

                Map<TrustMarkType, List<EntityID>> map = new LinkedHashMap<>();
                map.put(TM_TYPE, Arrays.asList(issuers));
                return map;
        }


        private static TrustChain trustChain(final EntityConfiguration leafEC,
                                             final EntityConfiguration anchorEC) {

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(ANCHOR_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                try {
                        return new TrustChain(leafEC, Collections.singletonList(anchorAboutLeaf), anchorEC);
                } catch (InvalidTrustChainException e) {
                        throw new RuntimeException(e);
                }
        }


        private static TrustMark signedTrustMark(final EntityID issuerID,
                                                 final EntityID subjectID,
                                                 final RSAKey signingJWK,
                                                 final long iatOffsetSeconds,
                                                 final Long expOffsetSeconds)
                throws JOSEException {

                return signedTrustMarkOfType(
                        issuerID, subjectID, signingJWK, iatOffsetSeconds, expOffsetSeconds, TM_TYPE);
        }


        private static TrustMark signedTrustMarkOfType(final EntityID issuerID,
                                                       final EntityID subjectID,
                                                       final RSAKey signingJWK,
                                                       final long iatOffsetSeconds,
                                                       final Long expOffsetSeconds,
                                                       final TrustMarkType type)
                throws JOSEException {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS + iatOffsetSeconds);
                Date exp = expOffsetSeconds != null
                        ? DateUtils.fromSecondsSinceEpoch(nowTS + expOffsetSeconds)
                        : null;

                TrustMarkClaimsSet claims = new TrustMarkClaimsSet(
                        new Issuer(issuerID.getValue()),
                        new Subject(subjectID.getValue()),
                        type,
                        iat,
                        exp);

                return TrustMark.sign(claims, signingJWK);
        }


        private static EntityConfiguration externalIssuerEC() {

                return mockEC(EXTERNAL_ISSUER_ID)
                        .signingJWK(EXTERNAL_ISSUER_JWK)
                        .jwks(EXTERNAL_ISSUER_JWK_SET)
                        .authorityHints(ANCHOR_ID)
                        .build();
        }


        private static SubordinateStatement anchorAboutExternalIssuer() {

                return mockSS(ANCHOR_ID, EXTERNAL_ISSUER_ID)
                        .signedBy(ANCHOR_JWK)
                        .subjectJwks(EXTERNAL_ISSUER_JWK_SET)
                        .build();
        }


        private static EntityConfiguration anchorECForExternalIssuer(
                final Map<TrustMarkType, List<EntityID>> trustMarkIssuers) {

                return mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .fetchEndpoint()
                        .trustMarkIssuers(trustMarkIssuers)
                        .build();
        }


        private static EntityStatementRetriever retrieverForExternalIssuer(
                final EntityConfiguration issuerEC)
                throws IOException {

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                when(retriever.fetchEntityConfiguration(EXTERNAL_ISSUER_ID)).thenReturn(issuerEC);
                when(retriever.fetchSubordinateStatement(
                        eq(ANCHOR_ID),
                        any(Supplier.class),
                        eq(EXTERNAL_ISSUER_ID)))
                        .thenReturn(anchorAboutExternalIssuer());
                return retriever;
        }


        private static TrustMarkVerifier verifier(final EntityStatementRetriever retriever) {

                return new TrustMarkVerifier(retriever);
        }


        private static TrustMarkVerifier verifier(final EntityStatementRetriever retriever,
                                                  final List<JWSAlgorithm> permittedJWSAlgs) {

                return new TrustMarkVerifier(retriever, permittedJWSAlgs);
        }


        private static void verifyRetrieverNeverFetched(final EntityStatementRetriever retriever)
                throws IOException {

                verify(retriever, never()).fetchEntityConfiguration(any(EntityID.class));
                verify(retriever, never()).fetchSubordinateStatement(
                        any(EntityID.class),
                        any(Supplier.class),
                        any(EntityID.class));
        }


        private static void verifyExternalIssuerResolvedOnce(
                final EntityStatementRetriever retriever)
                throws IOException {

                verify(retriever, times(1)).fetchEntityConfiguration(EXTERNAL_ISSUER_ID);
                verify(retriever, times(1)).fetchSubordinateStatement(
                        eq(ANCHOR_ID),
                        any(Supplier.class),
                        eq(EXTERNAL_ISSUER_ID));
        }


        @Test
        void verifyNoTrustMarksInLeafReturnsEmptyList()
                throws Exception {

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                TrustMarkVerifier verifier = verifier(retriever);

                assertTrue(verifier.verify(trustChain(leafEC, anchorEC), TM_TYPE).isEmpty());
                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyNoTrustMarkOfRequestedTypeReturnsEmptyList()
                throws Exception {

                TrustMark otherTypeTrustMark = signedTrustMarkOfType(
                        ANCHOR_ID,
                        LEAF_ID,
                        ANCHOR_JWK,
                        -10,
                        3600L,
                        OTHER_TM_TYPE);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(otherTypeTrustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                TrustMarkVerifier verifier = verifier(retriever);

                assertTrue(verifier.verify(trustChain(leafEC, anchorEC), TM_TYPE).isEmpty());
                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyNullTrustChainRejected()
                throws Exception {

                try {
                        new TrustMarkVerifier().verify(null, TM_TYPE);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }
        }


        @Test
        void verifyNullTypeRejected()
                throws Exception {

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), null);
                        fail();
                } catch (NullPointerException e) {
                        // Objects.requireNonNull — no application message to assert
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyNoTrustAnchorConfiguration()
                throws Exception {

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(
                                signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -10, 3600L))))
                        .build();

                SubordinateStatement anchorAboutLeaf = mockSS(ANCHOR_ID, LEAF_ID)
                        .signedBy(ANCHOR_JWK)
                        .subjectJwks(LEAF_JWK_SET)
                        .build();

                TrustChain chain = new TrustChain(leafEC, Collections.singletonList(anchorAboutLeaf));

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(chain, TM_TYPE);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals(
                                "The trust chain must include the trust anchor entity configuration",
                                e.getMessage());
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyNoTrustMarkIssuers()
                throws Exception {

                TrustMark trustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -10, 3600L);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Trust mark type is not listed in trust anchor trust_mark_issuers",
                                e.getMessage());
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyTypeNotListedInTrustMarkIssuers()
                throws Exception {

                TrustMark trustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -10, 3600L);

                Map<TrustMarkType, List<EntityID>> issuers = new LinkedHashMap<>();
                issuers.put(OTHER_TM_TYPE, Collections.singletonList(ANCHOR_ID));

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(issuers)
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Trust mark type is not listed in trust anchor trust_mark_issuers",
                                e.getMessage());
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyIssuerIsAnchorOneTrustMark()
                throws Exception {

                TrustMark trustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -10, 3600L);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(1, verified.size());
                assertEquals(trustMark.getSignedJWT().serialize(), verified.get(0).getSignedJWT().serialize());
                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyDisallowedJWSAlgorithm()
                throws Exception {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS - 10);
                Date exp = DateUtils.fromSecondsSinceEpoch(nowTS + 3600);

                TrustMarkClaimsSet claims = new TrustMarkClaimsSet(
                        new Issuer(ANCHOR_ID.getValue()),
                        new Subject(LEAF_ID.getValue()),
                        TM_TYPE,
                        iat,
                        exp);

                TrustMark trustMark = TrustMark.sign(claims, TM_ES256_JWK, JWSAlgorithm.ES256);

                JWKSet anchorJwksWithEs256 = new JWKSet(
                        Arrays.asList(ANCHOR_JWK.toPublicJWK(), TM_ES256_JWK.toPublicJWK()));

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(anchorJwksWithEs256)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS)
                                .verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertTrue(e.getMessage().contains("JWS algorithm not permitted"));
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyIssuerIsAnchorMultipleTrustMarksSameType()
                throws Exception {

                TrustMark trustMark1 = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -20, 3600L);
                TrustMark trustMark2 = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -10, 7200L);

                List<TrustMarkEntry> marks = Arrays.asList(
                        new TrustMarkEntry(trustMark1),
                        new TrustMarkEntry(trustMark2));

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(marks)
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(2, verified.size());
                assertEquals(trustMark1.getSignedJWT().serialize(), verified.get(0).getSignedJWT().serialize());
                assertEquals(trustMark2.getSignedJWT().serialize(), verified.get(1).getSignedJWT().serialize());
                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyTrustedIssuersEmptyListExternalIssuer()
                throws Exception {

                TrustMark trustMark = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);

                Map<TrustMarkType, List<EntityID>> issuers = new LinkedHashMap<>();
                issuers.put(TM_TYPE, Collections.emptyList());

                EntityConfiguration anchorEC = anchorECForExternalIssuer(issuers);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverForExternalIssuer(externalIssuerEC());

                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(1, verified.size());
                assertEquals(trustMark.getSignedJWT().serialize(), verified.get(0).getSignedJWT().serialize());
                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyTrustedIssuersListExternalIssuerContainsIssuer()
                throws Exception {

                TrustMark trustMark = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);

                EntityConfiguration anchorEC = anchorECForExternalIssuer(
                        trustMarkIssuersClaim(EXTERNAL_ISSUER_ID));

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverForExternalIssuer(externalIssuerEC());

                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(1, verified.size());
                assertEquals(trustMark.getSignedJWT().serialize(), verified.get(0).getSignedJWT().serialize());
                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyExternalIssuerWithZeroMaxPathLengthFromImmediateSuperior()
                throws Exception {

                EntityID intermediateID = new EntityID("https://intermediate.example.com");
                RSAKey intermediateJWK = new RSAKeyGenerator(2048)
                        .keyUse(KeyUse.SIGNATURE)
                        .keyID("intermediate")
                        .generate();
                JWKSet intermediateJWKSet = new JWKSet(intermediateJWK.toPublicJWK());

                TrustMark trustMark = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);
                EntityConfiguration anchorEC = anchorECForExternalIssuer(trustMarkIssuersClaim(EXTERNAL_ISSUER_ID));
                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityConfiguration issuerEC = mockEC(EXTERNAL_ISSUER_ID)
                        .signingJWK(EXTERNAL_ISSUER_JWK)
                        .jwks(EXTERNAL_ISSUER_JWK_SET)
                        .authorityHints(intermediateID)
                        .build();
                EntityConfiguration intermediateEC = mockEC(intermediateID)
                        .signingJWK(intermediateJWK)
                        .jwks(intermediateJWKSet)
                        .authorityHints(ANCHOR_ID)
                        .fetchEndpoint()
                        .build();

                SubordinateStatement intermediateAboutIssuer = mockSS(intermediateID, EXTERNAL_ISSUER_ID)
                        .signedBy(intermediateJWK)
                        .subjectJwks(EXTERNAL_ISSUER_JWK_SET)
                        .constraints(new Constraints(0))
                        .build();
                SubordinateStatement anchorAboutIntermediate = mockSS(ANCHOR_ID, intermediateID)
                        .signedBy(ANCHOR_JWK)
                        .subjectJwks(intermediateJWKSet)
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                when(retriever.fetchEntityConfiguration(EXTERNAL_ISSUER_ID)).thenReturn(issuerEC);
                when(retriever.fetchEntityConfiguration(intermediateID)).thenReturn(intermediateEC);
                when(retriever.fetchSubordinateStatement(eq(intermediateID), any(Supplier.class), eq(EXTERNAL_ISSUER_ID)))
                        .thenReturn(intermediateAboutIssuer);
                when(retriever.fetchSubordinateStatement(eq(ANCHOR_ID), any(Supplier.class), eq(intermediateID)))
                        .thenReturn(anchorAboutIntermediate);

                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(1, verified.size());
                assertEquals(trustMark.getSignedJWT().serialize(), verified.get(0).getSignedJWT().serialize());
        }


        @Test
        void verifyTrustMarkWithoutExp()
                throws Exception {

                TrustMark trustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -10, null);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(1, verified.size());
                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyTrustMarkSubjectMismatch()
                throws Exception {

                EntityID otherSubject = new EntityID("https://other.example.com");
                TrustMark trustMark = signedTrustMark(ANCHOR_ID, otherSubject, ANCHOR_JWK, -10, 3600L);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Trust mark subject does not match entity configuration subject",
                                e.getMessage());
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyTrustMarkOutsideValidityWindow()
                throws Exception {

                TrustMark trustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -7200, -10L);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Trust mark is not within its validity window", e.getMessage());
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyTrustMarkIssuerNotTrusted()
                throws Exception {

                EntityID untrustedIssuer = new EntityID("https://untrusted.example.com");
                TrustMark trustMark = signedTrustMark(untrustedIssuer, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(EXTERNAL_ISSUER_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertTrue(e.getMessage().startsWith("Trust mark issuer " + untrustedIssuer));
                        assertTrue(e.getMessage().contains("is not trusted for type"));
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyTrustMarkSignatureVerificationFailed()
                throws Exception {

                TrustMark trustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, WRONG_TM_SIGNING_JWK, -10, 3600L);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Invalid trust mark: JWT rejected: Another JOSE algorithm expected, or no matching key(s) found",
                                e.getMessage()
                        );
                }

                verifyRetrieverNeverFetched(retriever);
        }


        @Test
        void verifyExternalIssuerEntityConfigurationOutsideValidityWindow()
                throws Exception {

                TrustMark trustMark = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);

                EntityConfiguration anchorEC = anchorECForExternalIssuer(
                        trustMarkIssuersClaim(EXTERNAL_ISSUER_ID));

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityConfiguration expiredIssuerEC = mockEC(EXTERNAL_ISSUER_ID)
                        .signingJWK(EXTERNAL_ISSUER_JWK)
                        .jwks(EXTERNAL_ISSUER_JWK_SET)
                        .authorityHints(ANCHOR_ID)
                        .issuedAtOffsetSeconds(-7200)
                        .expirationOffsetSeconds(-10)
                        .build();

                EntityStatementRetriever retriever = retrieverForExternalIssuer(expiredIssuerEC);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertTrue(e.getMessage().contains("Couldn't resolve trust chain"));
                        assertTrue(e.getMessage().contains("not within its validity window"));
                }

                verify(retriever, times(1)).fetchEntityConfiguration(EXTERNAL_ISSUER_ID);
        }


        @Test
        void verifyExternalIssuerTrustChainMissing()
                throws Exception {

                TrustMark trustMark = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);

                EntityConfiguration anchorEC = anchorECForExternalIssuer(
                        trustMarkIssuersClaim(EXTERNAL_ISSUER_ID));

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                // Issuer EC without authority_hints — no §10 chain to the trust anchor
                EntityConfiguration issuerECWithoutHints = mockEC(EXTERNAL_ISSUER_ID)
                        .signingJWK(EXTERNAL_ISSUER_JWK)
                        .jwks(EXTERNAL_ISSUER_JWK_SET)
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                when(retriever.fetchEntityConfiguration(EXTERNAL_ISSUER_ID))
                        .thenReturn(issuerECWithoutHints);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertTrue(e.getMessage().contains("Couldn't resolve trust chain"));
                        assertTrue(e.getMessage().contains("no authority_hints"));
                }

                verify(retriever, times(1)).fetchEntityConfiguration(EXTERNAL_ISSUER_ID);
        }


        @Test
        void verifyExternalIssuerFetchFailed()
                throws Exception {

                TrustMark trustMark = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);

                EntityConfiguration anchorEC = anchorECForExternalIssuer(
                        trustMarkIssuersClaim(EXTERNAL_ISSUER_ID));

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                when(retriever.fetchEntityConfiguration(EXTERNAL_ISSUER_ID))
                        .thenThrow(new IOException("Fetch failed"));

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertTrue(e.getMessage().contains("Couldn't resolve trust chain"));
                        assertTrue(e.getMessage().contains("Fetch failed"));
                }

                verify(retriever, times(1)).fetchEntityConfiguration(EXTERNAL_ISSUER_ID);
        }


        @Test
        void verifyExternalIssuerTwoTrustMarksSameIssuerFetchesOnce()
                throws Exception {

                TrustMark trustMark1 = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -20, 3600L);
                TrustMark trustMark2 = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 7200L);

                EntityConfiguration anchorEC = anchorECForExternalIssuer(
                        trustMarkIssuersClaim(EXTERNAL_ISSUER_ID));

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Arrays.asList(
                                new TrustMarkEntry(trustMark1),
                                new TrustMarkEntry(trustMark2)))
                        .build();

                EntityStatementRetriever retriever = retrieverForExternalIssuer(externalIssuerEC());

                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(2, verified.size());
                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyEntityConfigurationCacheHit()
                throws Exception {

                TrustMark trustMark = signedTrustMark(EXTERNAL_ISSUER_ID, LEAF_ID, EXTERNAL_ISSUER_JWK, -10, 3600L);

                EntityConfiguration anchorEC = anchorECForExternalIssuer(
                        trustMarkIssuersClaim(EXTERNAL_ISSUER_ID));

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityConfiguration issuerEC = externalIssuerEC();

                TestCache cache = new TestCache();
                cache.put(
                        EXTERNAL_ISSUER_ID,
                        issuerEC,
                        issuerEC.getClaimsSet().getExpirationTime());

                EntityStatementRetriever underlying = mock(EntityStatementRetriever.class);
                when(underlying.fetchSubordinateStatement(
                        eq(ANCHOR_ID),
                        any(Supplier.class),
                        eq(EXTERNAL_ISSUER_ID)))
                        .thenReturn(anchorAboutExternalIssuer());

                EntityConfigurationRetriever cachedECRetriever =
                        new CachingEntityConfigurationRetriever(underlying, cache);

                EntityStatementRetriever retriever = new EntityStatementRetriever() {
                        @Override
                        public EntityConfiguration fetchEntityConfiguration(final EntityID target)
                                throws IOException {
                                return cachedECRetriever.fetchEntityConfiguration(target);
                        }

                        @Override
                        public SubordinateStatement fetchSubordinateStatement(
                                final EntityID issuer,
                                final Supplier<URI> fetchEndpointResolver,
                                final EntityID subject)
                                throws IOException {
                                return underlying.fetchSubordinateStatement(
                                        issuer, fetchEndpointResolver, subject);
                        }
                };

                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);

                assertEquals(1, verified.size());
                verify(underlying, never()).fetchEntityConfiguration(any(EntityID.class));
                verify(underlying, times(1)).fetchSubordinateStatement(
                        eq(ANCHOR_ID),
                        any(Supplier.class),
                        eq(EXTERNAL_ISSUER_ID));
        }


        @Test
        void verifyTwoTrustMarksFirstFailsBeforeSecond()
                throws Exception {

                TrustMark validTrustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, ANCHOR_JWK, -20, 3600L);
                TrustMark invalidTrustMark = signedTrustMark(ANCHOR_ID, LEAF_ID, WRONG_TM_SIGNING_JWK, -10, 7200L);

                EntityConfiguration anchorEC = mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .trustMarkIssuers(trustMarkIssuersClaim(ANCHOR_ID))
                        .build();

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Arrays.asList(
                                new TrustMarkEntry(invalidTrustMark),
                                new TrustMarkEntry(validTrustMark)))
                        .build();

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorEC), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Invalid trust mark: JWT rejected: Another JOSE algorithm expected, or no matching key(s) found",
                                e.getMessage()
                        );
                }

                verifyRetrieverNeverFetched(retriever);
        }
}
