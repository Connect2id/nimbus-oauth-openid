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

package com.nimbusds.openid.federation.sdk.entities;

import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.federation.sdk.registration.ClientRegistrationType;
import com.nimbusds.openid.federation.sdk.trust.TrustChain;
import com.nimbusds.openid.federation.sdk.trust.TrustChainTest;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMark;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkEntry;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class ResolvedEntityStatementClaimsSetTest {


        private static final Issuer ISS = new Issuer("https://abc-federation.c2id.com");


        private static final Subject SUB = new Subject("https://op.c2id.com");


        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(1000);


        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(2000);


        private static final OIDCProviderMetadata OP_METADATA = new OIDCProviderMetadata(
                new Issuer(SUB),
                Collections.singletonList(SubjectType.PAIRWISE),
                Collections.singletonList(ClientRegistrationType.AUTOMATIC),
                null,
                URI.create("https://op.c2id.com/jwks.jwt"),
                null);


        private static final Map<EntityType, JSONObject> METADATA = new HashMap<>();


        private static final TrustChain TRUST_CHAIN = TrustChainTest.createSampleTrustChain();


        static {
                METADATA.put(EntityType.OPENID_PROVIDER, OP_METADATA.toJSONObject());
        }


        @Test
        void claimNames() {

                assertEquals("iss", ResolvedEntityStatementClaimsSet.ISS_CLAIM_NAME);
                assertEquals("sub", ResolvedEntityStatementClaimsSet.SUB_CLAIM_NAME);
                assertEquals("iat", ResolvedEntityStatementClaimsSet.IAT_CLAIM_NAME);
                assertEquals("exp", ResolvedEntityStatementClaimsSet.EXP_CLAIM_NAME);
                assertEquals("metadata", ResolvedEntityStatementClaimsSet.METADATA_CLAIM_NAME);
                assertEquals("trust_chain", ResolvedEntityStatementClaimsSet.TRUST_CHAIN_CLAIM_NAME);
                assertEquals("trust_marks", ResolvedEntityStatementClaimsSet.TRUST_MARKS_CLAIM_NAME);

                assertTrue(ResolvedEntityStatementClaimsSet.getStandardClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.ISS_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getStandardClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.SUB_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getStandardClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.IAT_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getStandardClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.EXP_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getStandardClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.METADATA_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getStandardClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.TRUST_CHAIN_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getStandardClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.TRUST_MARKS_CLAIM_NAME));
                assertEquals(7, ResolvedEntityStatementClaimsSet.getStandardClaimNames().size());

                try {
                        ResolvedEntityStatementClaimsSet.getStandardClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }

                assertTrue(ResolvedEntityStatementClaimsSet.getRequiredClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.ISS_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getRequiredClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.SUB_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getRequiredClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.IAT_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getRequiredClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.EXP_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getRequiredClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.METADATA_CLAIM_NAME));
                assertTrue(ResolvedEntityStatementClaimsSet.getRequiredClaimNames()
                                                           .contains(ResolvedEntityStatementClaimsSet.TRUST_CHAIN_CLAIM_NAME));
                assertEquals(6, ResolvedEntityStatementClaimsSet.getRequiredClaimNames().size());

                try {
                        ResolvedEntityStatementClaimsSet.getRequiredClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void minimal()
                throws Exception {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                                  METADATA,
                                                                                                  TRUST_CHAIN);

                JSONObject jsonObject = claimsSet.toJSONObject();

                assertEquals(TRUST_CHAIN.toSerializedJWTs(), JSONObjectUtils.getStringList(jsonObject, "trust_chain"));

                claimsSet = new ResolvedEntityStatementClaimsSet(claimsSet.toJWTClaimsSet());

                assertEquals(ISS, claimsSet.getIssuer());
                assertEquals(SUB, claimsSet.getSubject());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertEquals(EXP, claimsSet.getExpirationTime());
                assertEquals(OP_METADATA.toJSONObject(), claimsSet.getMetadata(EntityType.OPENID_PROVIDER));
                assertEquals(TRUST_CHAIN.toSerializedJWTs(), claimsSet.getTrustChain().toSerializedJWTs());
                assertNull(claimsSet.getTrustMarks());

                // Test isExpired
                assertFalse(claimsSet.isExpired(EXP));
                assertTrue(claimsSet.isExpired(new Date(EXP.getTime() + 1000)));

                // clear trust_chain
                claimsSet.setTrustChain(null);
                assertNull(claimsSet.getTrustChain());
        }


        @Test
        void withTrustMarks()
                throws Exception {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                                  METADATA,
                                                                                                  TRUST_CHAIN);

                // trust_marks

                TrustMarkClaimsSet trustMarkClaimsSet_1 = new TrustMarkClaimsSet(
                        new Issuer("https://tm1.example.com"),
                        SUB,
                        new TrustMarkType("tm-1"),
                        IAT,
                        null);
                TrustMarkClaimsSet trustMarkClaimsSet_2 = new TrustMarkClaimsSet(
                        new Issuer("https://tm2.example.com"),
                        SUB,
                        new TrustMarkType("tm-2"),
                        IAT,
                        null);

                TrustMark tm_1 = TrustMark.sign(trustMarkClaimsSet_1,
                                                new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());
                TrustMark tm_2 = TrustMark.sign(trustMarkClaimsSet_2,
                                                new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());

                List<TrustMarkEntry> marks = new LinkedList<>();
                marks.add(new TrustMarkEntry(tm_1));
                marks.add(new TrustMarkEntry(tm_2));

                claimsSet.setTrustMarks(marks);

                assertEquals(marks.get(0).getType(), claimsSet.getTrustMarks().get(0).getType());
                assertEquals(marks.get(0).getTrustMark().getSignedJWT().serialize(),
                             claimsSet.getTrustMarks().get(0).getTrustMark().getSignedJWT().serialize());
                assertEquals(marks.get(1).getType(), claimsSet.getTrustMarks().get(1).getType());
                assertEquals(marks.get(1).getTrustMark().getSignedJWT().serialize(),
                             claimsSet.getTrustMarks().get(1).getTrustMark().getSignedJWT().serialize());
                assertEquals(2, claimsSet.getTrustMarks().size());

                assertEquals(2, claimsSet.getTrustMarkTypes().size());
                assertTrue(claimsSet.getTrustMarkTypes().contains(new TrustMarkType("tm-1")));
                assertTrue(claimsSet.getTrustMarkTypes().contains(new TrustMarkType("tm-2")));
                assertEquals(tm_1.getSignedJWT().serialize(),
                             claimsSet.getTrustMarkByType(new TrustMarkType("tm-1")).getSignedJWT().serialize());
                assertNull(claimsSet.getTrustMarkByType(new TrustMarkType("tm-unknown")));

                // clear trust_marks
                claimsSet.setTrustMarks(null);
                assertNull(claimsSet.getTrustMarks());
        }


        @Test
        void entityIDConstructorAndFederationEntityMetadata() {

                FederationEntityMetadata fedMetadata = new FederationEntityMetadata();
                fedMetadata.setFetchEndpointURI(URI.create("https://fed.example.com/fetch"));

                Map<EntityType, JSONObject> metadata = new HashMap<>();
                metadata.put(EntityType.FEDERATION_ENTITY, fedMetadata.toJSONObject());

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(
                        new EntityID("https://fed.example.com"),
                        new EntityID("https://op.example.com"),
                        IAT,
                        EXP,
                        metadata,
                        TRUST_CHAIN);

                assertEquals("https://fed.example.com", claimsSet.getIssuer().getValue());
                assertEquals("https://op.example.com", claimsSet.getSubject().getValue());

                assertEquals(URI.create("https://fed.example.com/fetch"),
                             claimsSet.getFederationEntityMetadata().getFetchEndpointURI());

                // absent federation entity metadata
                ResolvedEntityStatementClaimsSet noFedMetadata = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT,
                                                                                                      EXP,
                                                                                                      METADATA, TRUST_CHAIN);
                assertNull(noFedMetadata.getFederationEntityMetadata());
        }


        @Test
        void invalidJWTClaimsSet() {

                try {
                        new ResolvedEntityStatementClaimsSet(new JWTClaimsSet.Builder().build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }


        @Test
        void constructorRejectNullIssuerAsEntityID() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                null,
                                new EntityID("https://op.example.com"),
                                new Date(),
                                new Date(),
                                METADATA,
                                TRUST_CHAIN);
                });
        }


        @Test
        void constructorRejectNullSubjectAsEntityID() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                new EntityID("https://fed.example.com"),
                                null,
                                new Date(),
                                new Date(),
                                METADATA,
                                TRUST_CHAIN);
                });
        }


        @Test
        void constructorRejectNullIssueTime() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                new EntityID("https://fed.example.com"),
                                new EntityID("https://op.example.com"),
                                null,
                                new Date(),
                                METADATA,
                                TRUST_CHAIN);
                });
        }


        @Test
        void constructorRejectNullExpirationTime() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                new EntityID("https://fed.example.com"),
                                new EntityID("https://op.example.com"),
                                new Date(),
                                null,
                                METADATA,
                                TRUST_CHAIN);
                });
        }


        @Test
        void constructorRejectNullMetadata() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                new EntityID("https://fed.example.com"),
                                new EntityID("https://op.example.com"),
                                new Date(),
                                new Date(),
                                null,
                                TRUST_CHAIN);
                });
        }


        @Test
        void constructorRejectNullTrustChain() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                new EntityID("https://fed.example.com"),
                                new EntityID("https://op.example.com"),
                                new Date(),
                                new Date(),
                                METADATA,
                                null);
                });
        }


        @Test
        void constructorRejectNullIssuer() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                null,
                                new Subject("https://op.example.com"),
                                new Date(),
                                new Date(),
                                METADATA,
                                TRUST_CHAIN);
                });
        }


        @Test
        void constructorRejectNullSubject() {
                assertThrows(NullPointerException.class, ()->{

                        new ResolvedEntityStatementClaimsSet(
                                new Issuer("https://fed.example.com"),
                                null,
                                new Date(),
                                new Date(),
                                METADATA,
                                TRUST_CHAIN);
                });
        }


        @Test
        void validate()
                throws Exception {

                ResolvedEntityStatementClaimsSet claimsSet = new ResolvedEntityStatementClaimsSet(ISS, SUB, IAT, EXP,
                                                                                                  METADATA,
                                                                                                  TRUST_CHAIN);

                // pass
                claimsSet.validate();

                // remove iss
                try {
                        new ResolvedEntityStatementClaimsSet(
                                new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
                                        .issuer(null)
                                        .build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iss", e.getMessage());
                }

                // remove sub
                try {
                        new ResolvedEntityStatementClaimsSet(
                                new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
                                        .subject(null)
                                        .build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }

                // remove iat
                try {
                        new ResolvedEntityStatementClaimsSet(
                                new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
                                        .issueTime(null)
                                        .build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }

                // remove exp
                try {
                        new ResolvedEntityStatementClaimsSet(
                                new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
                                        .expirationTime(null)
                                        .build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid exp", e.getMessage());
                }

                // remove metadata
                try {
                        new ResolvedEntityStatementClaimsSet(
                                new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
                                        .claim(ResolvedEntityStatementClaimsSet.METADATA_CLAIM_NAME,
                                               null)
                                        .build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid metadata", e.getMessage());
                }

                // remove trust_chain
                try {
                        new ResolvedEntityStatementClaimsSet(
                                new JWTClaimsSet.Builder(claimsSet.toJWTClaimsSet())
                                        .claim(ResolvedEntityStatementClaimsSet.TRUST_CHAIN_CLAIM_NAME,
                                               null)
                                        .build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_chain", e.getMessage());
                }
        }
}
