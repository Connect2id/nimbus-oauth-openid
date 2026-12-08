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
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.trust.InvalidTrustChainException;
import com.nimbusds.openid.federation.sdk.trust.ResolveException;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;


class TrustMarkVerifier_delegationTest {


        private static final RSAKey ANCHOR_JWK;


        private static final JWKSet ANCHOR_JWK_SET;


        private static final RSAKey LEAF_JWK;


        private static final JWKSet LEAF_JWK_SET;


        private static final RSAKey EXTERNAL_ISSUER_JWK;


        private static final JWKSet EXTERNAL_ISSUER_JWK_SET;


        private static final RSAKey OWNER_JWK;


        private static final JWKSet OWNER_JWK_SET;


        private static final RSAKey WRONG_DELEGATION_SIGNING_JWK;


        private static final EntityID ANCHOR_ID = new EntityID("https://federation.com");


        private static final EntityID LEAF_ID = new EntityID("https://leaf.example.com");


        private static final EntityID EXTERNAL_ISSUER_ID = new EntityID("https://tm-issuer.example.com");


        private static final EntityID OWNER_ID = new EntityID("https://tm-owner.example.com");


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

                        OWNER_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("o1")
                                .generate();
                        OWNER_JWK_SET = new JWKSet(OWNER_JWK.toPublicJWK());

                        WRONG_DELEGATION_SIGNING_JWK = new RSAKeyGenerator(2048)
                                .keyUse(KeyUse.SIGNATURE)
                                .keyID("w1")
                                .generate();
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


                private List<TrustMarkEntry> trustMarks;


                private Map<TrustMarkType, List<EntityID>> trustMarkIssuers;


                private Map<TrustMarkType, TrustMarkOwner> trustMarkOwners;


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


                EntityConfigurationBuilder trustMarks(final List<TrustMarkEntry> trustMarks) {
                        this.trustMarks = trustMarks;
                        return this;
                }


                EntityConfigurationBuilder trustMarkIssuers(final Map<TrustMarkType, List<EntityID>> trustMarkIssuers) {
                        this.trustMarkIssuers = trustMarkIssuers;
                        return this;
                }


                EntityConfigurationBuilder trustMarkOwners(final Map<TrustMarkType, TrustMarkOwner> trustMarkOwners) {
                        this.trustMarkOwners = trustMarkOwners;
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
                                DateUtils.fromSecondsSinceEpoch(nowTS),
                                DateUtils.fromSecondsSinceEpoch(nowTS + 3600),
                                jwks.toPublicJWKSet());

                        if (trustMarks != null) {
                                claims.setTrustMarks(trustMarks);
                        }

                        if (trustMarkIssuers != null) {
                                claims.setTrustMarkIssuers(trustMarkIssuers);
                        }

                        if (trustMarkOwners != null) {
                                claims.setTrustMarkOwners(trustMarkOwners);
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


        private static Map<TrustMarkType, List<EntityID>> trustMarkIssuersClaim(final EntityID... issuers) {

                Map<TrustMarkType, List<EntityID>> map = new LinkedHashMap<>();
                map.put(TM_TYPE, Arrays.asList(issuers));
                return map;
        }


        private static Map<TrustMarkType, TrustMarkOwner> trustMarkOwnersClaim(final EntityID owner) {

                Map<TrustMarkType, TrustMarkOwner> map = new LinkedHashMap<>();
                map.put(TM_TYPE, new TrustMarkOwner(new Subject(owner.getValue()), OWNER_JWK_SET.toPublicJWKSet()));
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


        private static TrustMarkDelegation signedDelegation(final EntityID ownerID,
                                                            final EntityID issuerID,
                                                            final RSAKey signingJWK,
                                                            final long iatOffsetSeconds,
                                                            final Long expOffsetSeconds)
                throws JOSEException {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS + iatOffsetSeconds);
                Date exp = expOffsetSeconds != null
                        ? DateUtils.fromSecondsSinceEpoch(nowTS + expOffsetSeconds)
                        : null;

                TrustMarkDelegationClaimsSet claims = new TrustMarkDelegationClaimsSet(
                        new Issuer(ownerID.getValue()),
                        new Subject(issuerID.getValue()),
                        TM_TYPE,
                        iat,
                        exp);

                return TrustMarkDelegation.sign(claims, signingJWK);
        }


        private static TrustMark signedTrustMarkWithDelegation(final TrustMarkDelegation delegation,
                                                               final long iatOffsetSeconds,
                                                               final Long expOffsetSeconds)
                throws JOSEException {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS + iatOffsetSeconds);
                Date exp = expOffsetSeconds != null
                        ? DateUtils.fromSecondsSinceEpoch(nowTS + expOffsetSeconds)
                        : null;

                TrustMarkClaimsSet claims = new TrustMarkClaimsSet(
                        new Issuer(EXTERNAL_ISSUER_ID.getValue()),
                        new Subject(LEAF_ID.getValue()),
                        TM_TYPE,
                        iat,
                        exp);
                claims.setDelegation(delegation);

                return TrustMark.sign(claims, EXTERNAL_ISSUER_JWK);
        }


        private static TrustMark signedTrustMarkWithoutDelegation(final long iatOffsetSeconds,
                                                                  final Long expOffsetSeconds)
                throws JOSEException {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());
                Date iat = DateUtils.fromSecondsSinceEpoch(nowTS + iatOffsetSeconds);
                Date exp = expOffsetSeconds != null
                        ? DateUtils.fromSecondsSinceEpoch(nowTS + expOffsetSeconds)
                        : null;

                TrustMarkClaimsSet claims = new TrustMarkClaimsSet(
                        new Issuer(EXTERNAL_ISSUER_ID.getValue()),
                        new Subject(LEAF_ID.getValue()),
                        TM_TYPE,
                        iat,
                        exp);

                return TrustMark.sign(claims, EXTERNAL_ISSUER_JWK);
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


        private static EntityStatementRetriever retrieverReturningExternalIssuerEC()
                throws IOException {

                EntityStatementRetriever retriever = mock(EntityStatementRetriever.class);
                when(retriever.fetchEntityConfiguration(EXTERNAL_ISSUER_ID)).thenReturn(externalIssuerEC());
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


        private static void verifyExternalIssuerResolvedOnce(
                final EntityStatementRetriever retriever)
                throws IOException {

                verify(retriever, times(1)).fetchEntityConfiguration(EXTERNAL_ISSUER_ID);
                verify(retriever, times(1)).fetchSubordinateStatement(
                        eq(ANCHOR_ID),
                        any(Supplier.class),
                        eq(EXTERNAL_ISSUER_ID));
        }


        private static EntityConfiguration anchorECWithOwners() {

                return mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .fetchEndpoint()
                        .trustMarkIssuers(trustMarkIssuersClaim(EXTERNAL_ISSUER_ID))
                        .trustMarkOwners(trustMarkOwnersClaim(OWNER_ID))
                        .build();
        }


        private static EntityConfiguration anchorECWithoutOwners() {

                return mockEC(ANCHOR_ID)
                        .signingJWK(ANCHOR_JWK)
                        .jwks(ANCHOR_JWK_SET)
                        .fetchEndpoint()
                        .trustMarkIssuers(trustMarkIssuersClaim(EXTERNAL_ISSUER_ID))
                        .build();
        }


        @Test
        void verifyWithDelegation()
                throws Exception {

                TrustMarkDelegation delegation = signedDelegation(OWNER_ID, EXTERNAL_ISSUER_ID, OWNER_JWK, -10, 3600L);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();
                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);

                assertEquals(1, verified.size());
                assertEquals(trustMark.getSignedJWT().serialize(), verified.get(0).getSignedJWT().serialize());
                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyDelegationWithoutExp()
                throws Exception {

                TrustMarkDelegation delegation = signedDelegation(OWNER_ID, EXTERNAL_ISSUER_ID, OWNER_JWK, -10, null);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();
                List<TrustMark> verified = verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);

                assertEquals(1, verified.size());
                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyOwnerConfiguredMissingDelegation()
                throws Exception {

                TrustMark trustMark = signedTrustMarkWithoutDelegation(-10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Trust mark must contain a delegation claim", e.getMessage());
                }

                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyOwnerNotConfiguredDelegationPresent()
                throws Exception {

                TrustMarkDelegation delegation = signedDelegation(OWNER_ID, EXTERNAL_ISSUER_ID, OWNER_JWK, -10, 3600L);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorECWithoutOwners()), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Trust mark delegation is not configured in trust anchor trust_mark_owners",
                                e.getMessage());
                }

                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyDelegationSubjectMismatch()
                throws Exception {

                EntityID wrongIssuer = new EntityID("https://wrong-issuer.example.com");
                TrustMarkDelegation delegation = signedDelegation(OWNER_ID, wrongIssuer, OWNER_JWK, -10, 3600L);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Trust mark issuer does not match delegation subject", e.getMessage());
                }

                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyDelegationIssuerMismatch()
                throws Exception {

                EntityID wrongOwner = new EntityID("https://wrong-owner.example.com");
                TrustMarkDelegation delegation = signedDelegation(wrongOwner, EXTERNAL_ISSUER_ID, OWNER_JWK, -10, 3600L);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Trust mark owner does not match delegation issuer", e.getMessage());
                }

                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyDelegationTypeMismatch()
                throws Exception {

                long nowTS = DateUtils.toSecondsSinceEpoch(new Date());

                TrustMarkDelegationClaimsSet delegationClaims = new TrustMarkDelegationClaimsSet(
                        new Issuer(OWNER_ID.getValue()),
                        new Subject(EXTERNAL_ISSUER_ID.getValue()),
                        OTHER_TM_TYPE,
                        DateUtils.fromSecondsSinceEpoch(nowTS - 10),
                        DateUtils.fromSecondsSinceEpoch(nowTS + 3600));
                TrustMarkDelegation delegation = TrustMarkDelegation.sign(delegationClaims, OWNER_JWK);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Trust mark type does not match delegation trust_mark_type", e.getMessage());
                }

                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyDelegationOutsideValidityWindow()
                throws Exception {

                TrustMarkDelegation delegation = signedDelegation(OWNER_ID, EXTERNAL_ISSUER_ID, OWNER_JWK, -7200, -10L);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals("Trust mark delegation is not within its validity window", e.getMessage());
                }

                verifyExternalIssuerResolvedOnce(retriever);
        }


        @Test
        void verifyDelegationSignatureVerificationFailed()
                throws Exception {

                TrustMarkDelegation delegation = signedDelegation(
                        OWNER_ID, EXTERNAL_ISSUER_ID, WRONG_DELEGATION_SIGNING_JWK, -10, 3600L);
                TrustMark trustMark = signedTrustMarkWithDelegation(delegation, -10, 3600L);

                EntityConfiguration leafEC = mockEC(LEAF_ID)
                        .signingJWK(LEAF_JWK)
                        .jwks(LEAF_JWK_SET)
                        .trustMarks(Collections.singletonList(new TrustMarkEntry(trustMark)))
                        .build();

                EntityStatementRetriever retriever = retrieverReturningExternalIssuerEC();

                try {
                        verifier(retriever).verify(trustChain(leafEC, anchorECWithOwners()), TM_TYPE);
                        fail();
                } catch (ResolveException e) {
                        assertEquals(
                                "Invalid trust mark delegation: JWT rejected: Another JOSE algorithm expected, or no matching key(s) found",
                                e.getMessage()
                        );
                }

                verifyExternalIssuerResolvedOnce(retriever);
        }
}
