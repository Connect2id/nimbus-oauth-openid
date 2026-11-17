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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.trust.marks.*;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class EntityConfigurationClaimsSetTest {


        private static final RSAKey RSA_JWK;


        private static final JWKSet JWK_SET;


        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(4096)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        JWK_SET = new JWKSet(RSA_JWK);
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void claimNames() {
                assertEquals("iss", EntityConfigurationClaimsSet.ISS_CLAIM_NAME);
                assertEquals("sub", EntityConfigurationClaimsSet.SUB_CLAIM_NAME);
                assertEquals("iat", EntityConfigurationClaimsSet.IAT_CLAIM_NAME);
                assertEquals("exp", EntityConfigurationClaimsSet.EXP_CLAIM_NAME);
                assertEquals("jwks", EntityConfigurationClaimsSet.JWKS_CLAIM_NAME);
                assertEquals("metadata", EntityConfigurationClaimsSet.METADATA_CLAIM_NAME);
                assertEquals("crit", EntityConfigurationClaimsSet.CRIT_CLAIM_NAME);
                assertEquals("authority_hints", EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME);
                assertEquals("trust_anchor_hints", EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME);
                assertEquals("trust_marks", EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME);
                assertEquals("trust_mark_issuers", EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME);
                assertEquals("trust_mark_owners", EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME);

                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.ISS_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.SUB_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.IAT_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.EXP_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.JWKS_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getStandardClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME));

                assertTrue(EntityConfigurationClaimsSet.getRequiredClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.ISS_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getRequiredClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.SUB_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getRequiredClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.IAT_CLAIM_NAME));
                assertTrue(EntityConfigurationClaimsSet.getRequiredClaimNames()
                                                       .contains(EntityConfigurationClaimsSet.EXP_CLAIM_NAME));

                try {
                        EntityConfigurationClaimsSet.getStandardClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }

                try {
                        EntityConfigurationClaimsSet.getRequiredClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void invalidJWTClaimsSet() {

                try {
                        new EntityConfigurationClaimsSet(new JWTClaimsSet.Builder().build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }


        @Test
        void constructorRejectNullIssuerSubjectAsEntityID() {
                assertThrows(NullPointerException.class, ()->{

                        new EntityConfigurationClaimsSet(
                                (EntityID)null,
                                new Date(),
                                new Date(),
                                JWK_SET.toPublicJWKSet());
                });
        }


        @Test
        void constructorRejectNullIatTime() {
                assertThrows(NullPointerException.class, ()->{

                        new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                null,
                                new Date(),
                                JWK_SET.toPublicJWKSet());
                });
        }


        @Test
        void constructorRejectNullExpTime() {
                assertThrows(NullPointerException.class, ()->{

                        new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                new Date(),
                                null,
                                JWK_SET.toPublicJWKSet());
                });
        }


        @Test
        void constructorAllowsNullJwks() {
                // Leaf entities may omit the jwks claim when permitted by the
                // OpenID Federation profile, so the constructor must accept it.
                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        new Date(),
                        new Date(),
                        null);
                assertNull(claimsSet.getJWKSet());
        }


        @Test
        void constructorRejectsJwksWithPrivateKeys() {

                try {
                        new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                new Date(),
                                new Date(),
                                JWK_SET);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The jwks must contain public keys only", e.getMessage());
                }
        }


        @Test
        void minimal() {

                Date now = DateUtils.nowWithSecondsPrecision();
                Date iat = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) - 1);
                Date exp = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) + 3600);

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        iat,
                        exp,
                        JWK_SET.toPublicJWKSet());

                assertEquals(new EntityID("https://rp.example.com").getValue(), claimsSet.getIssuer().getValue());
                assertEquals(new EntityID("https://rp.example.com").getValue(), claimsSet.getSubject().getValue());
                assertEquals(iat, claimsSet.getIssueTime());
                assertEquals(exp, claimsSet.getExpirationTime());
                assertEquals(JWK_SET.toJSONObject(), claimsSet.getJWKSet().toJSONObject());

                assertFalse(claimsSet.isExpired(now));
                assertTrue(claimsSet.isWithinValidityWindow(now));
        }


        @Test
        void isWithinValidityWindow() {

                Date now = DateUtils.nowWithSecondsPrecision();
                Date iat = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) - 1);
                Date exp = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) + 3600);

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        iat,
                        exp,
                        JWK_SET.toPublicJWKSet());

                assertEquals(new EntityID("https://rp.example.com").getValue(), claimsSet.getIssuer().getValue());
                assertEquals(new EntityID("https://rp.example.com").getValue(), claimsSet.getSubject().getValue());
                assertEquals(iat, claimsSet.getIssueTime());
                assertEquals(exp, claimsSet.getExpirationTime());
                assertEquals(JWK_SET.toJSONObject(), claimsSet.getJWKSet().toJSONObject());

                // At iat is outside the validity window
                assertFalse(claimsSet.isWithinValidityWindow(iat));

                // 1 second after iat
                Date oneSecondAfterIat = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(iat) + 1);
                assertTrue(claimsSet.isWithinValidityWindow(oneSecondAfterIat));

                // 1 second before exp
                Date oneSecondBeforeExp = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(exp) - 1);
                assertTrue(claimsSet.isWithinValidityWindow(oneSecondBeforeExp));

                // At exp is within the validity window
                assertTrue(claimsSet.isWithinValidityWindow(exp));

                // 1 second after exp
                Date oneSecondAfterExp = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(exp) + 1);
                assertFalse(claimsSet.isWithinValidityWindow(oneSecondAfterExp));
        }


        @Test
        void isWithinValidityWindowOptionalIatAndExp() {

                Date now = DateUtils.nowWithSecondsPrecision();
                Date iat = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) - 1);
                Date exp = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) + 3600);

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        iat,
                        exp,
                        JWK_SET.toPublicJWKSet());

                claimsSet.setIssueTime(null);
                assertTrue(claimsSet.isWithinValidityWindow(now));

                claimsSet.setIssueTime(iat);
                claimsSet.setDateClaim(EntityConfigurationClaimsSet.EXP_CLAIM_NAME, null);
                assertTrue(claimsSet.isWithinValidityWindow(now));

                claimsSet.setIssueTime(null);
                assertTrue(claimsSet.isWithinValidityWindow(now));
        }


        /**
         * Returns a JWT claims set builder pre-populated with the minimum required claims for a
         * valid entity configuration: iss == sub, iat, exp and a public jwks.
         */
        private static JWTClaimsSet.Builder validClaimsBuilder() {
                JWKSet publicJWKSet = new JWKSet(RSA_JWK).toPublicJWKSet();
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 60 * 60 * 1000);
                return new JWTClaimsSet.Builder()
                        .issuer("https://rp.example.com")
                        .subject("https://rp.example.com")
                        .issueTime(iat)
                        .expirationTime(exp)
                        .claim(EntityConfigurationClaimsSet.JWKS_CLAIM_NAME, publicJWKSet.toJSONObject());
        }


        @Test
        void validateHappyPath()
                throws Exception {
                JWKSet publicJWKSet = new JWKSet(RSA_JWK).toPublicJWKSet();
                Date now = DateUtils.nowWithSecondsPrecision();
                Date iat = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) - 30);
                Date exp = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) + 3600);

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .issuer("https://rp.example.com")
                        .subject("https://rp.example.com")
                        .issueTime(iat)
                        .expirationTime(exp)
                        .claim(EntityConfigurationClaimsSet.JWKS_CLAIM_NAME, publicJWKSet.toJSONObject())
                        .build();

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(jwtClaimsSet);

                assertEquals(new Issuer("https://rp.example.com"), claimsSet.getIssuer());
                assertEquals(new Subject("https://rp.example.com"), claimsSet.getSubject());
                assertEquals(new EntityID("https://rp.example.com"), claimsSet.getIssuerEntityID());
                assertEquals(new EntityID("https://rp.example.com"), claimsSet.getSubjectEntityID());
                assertEquals(iat, claimsSet.getIssueTime());
                assertEquals(exp, claimsSet.getExpirationTime());
                assertEquals(publicJWKSet.toJSONObject(), claimsSet.getJWKSet().toJSONObject());

                assertFalse(claimsSet.isExpired(now));
                assertTrue(claimsSet.isWithinValidityWindow(now));
        }


        @Test
        void validateIssAndSubMismatch() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .subject("https://different.example.com")
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Entity configuration " + EntityConfigurationClaimsSet.ISS_CLAIM_NAME
                                             + " must be equal to " + EntityConfigurationClaimsSet.SUB_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateInvalidAuthorityHints() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME, "not-a-list")
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateInvalidTrustAnchorHints() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME, "not-a-list")
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateInvalidTrustMarks() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME, "not-an-array")
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateInvalidTrustMarkIssuers() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME,
                               Arrays.asList("not", "an", "object"))
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateInvalidTrustMarkOwners() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME,
                               Arrays.asList("not", "an", "object"))
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsConstraintsClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME, new JSONObject())
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Entity configuration must not include "
                                             + SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsMetadataPolicyClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME, new JSONObject())
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Entity configuration must not include "
                                             + SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsMetadataPolicyCritClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME,
                               Collections.singletonList("x"))
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Entity configuration must not include "
                                             + SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsSourceEndpointClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME,
                               "https://source.example.com")
                        .build();
                try {
                        new EntityConfigurationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Entity configuration must not include "
                                             + SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME,
                                     e.getMessage());
                }
        }

        // -- set/get + JSON serialisation/parsing roundtrip --


        /**
         * Returns a fresh, minimally-valid {@link EntityConfigurationClaimsSet} that can be mutated
         * via setters and then roundtripped through
         * {@link EntityConfigurationClaimsSet#toJWTClaimsSet()} +
         * {@code new EntityConfigurationClaimsSet(JWTClaimsSet)}.
         */
        private static EntityConfigurationClaimsSet newValidClaimsSet() {
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 60 * 60 * 1000);
                return new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        iat,
                        exp,
                        new JWKSet(RSA_JWK).toPublicJWKSet());
        }


        @Test
        void metadataSetGetAndRoundtrip()
                throws Exception {
                JSONObject rpMetadata = new JSONObject();
                rpMetadata.put("redirect_uris",
                               Collections.singletonList("https://rp.example.com/cb"));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                assertFalse(claimsSet.hasMetadata());
                claimsSet.setMetadata(EntityType.OPENID_RELYING_PARTY, rpMetadata);
                assertTrue(claimsSet.hasMetadata());

                assertEquals(rpMetadata, claimsSet.getMetadata(EntityType.OPENID_RELYING_PARTY));

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(rpMetadata, roundtripped.getMetadata(EntityType.OPENID_RELYING_PARTY));

                // clear
                claimsSet.setMetadata(EntityType.OPENID_RELYING_PARTY, null);
                assertNull(claimsSet.getMetadata(EntityType.OPENID_RELYING_PARTY));
                assertFalse(claimsSet.hasMetadata());
        }


        @Test
        void federationEntityMetadataSetGetAndRoundtrip()
                throws Exception {
                FederationEntityMetadata fedMetadata = new FederationEntityMetadata();
                fedMetadata.setFetchEndpointURI(URI.create("https://ta.example.com/fetch"));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                assertFalse(claimsSet.hasMetadata());
                claimsSet.setMetadata(EntityType.FEDERATION_ENTITY, fedMetadata.toJSONObject());
                assertTrue(claimsSet.hasMetadata());

                assertEquals(fedMetadata.toJSONObject(), claimsSet.getFederationEntityMetadata().toJSONObject());

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(fedMetadata.toJSONObject(), roundtripped.getFederationEntityMetadata().toJSONObject());

                // clear
                claimsSet.setMetadata(EntityType.FEDERATION_ENTITY, null);
                assertNull(claimsSet.getFederationEntityMetadata());
                assertFalse(claimsSet.hasMetadata());
        }


        @Test
        void critSetGetAndRoundtrip()
                throws Exception {
                Set<String> crit = new HashSet<>(Arrays.asList("jti", "custom_claim"));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setCriticalExtensionClaims(crit);

                assertEquals(crit, claimsSet.getCriticalExtensionClaims());

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(crit, roundtripped.getCriticalExtensionClaims());

                // clear via empty set
                claimsSet.setCriticalExtensionClaims(Collections.emptySet());
                assertNull(claimsSet.getCriticalExtensionClaims());
        }


        @Test
        void authorityHintsSetGetAndRoundtrip()
                throws Exception {
                List<EntityID> hints = Arrays.asList(
                        new EntityID("https://int.example.com"),
                        new EntityID("https://ta.example.com"));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setAuthorityHints(hints);

                assertEquals(hints, claimsSet.getAuthorityHints());

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(hints, roundtripped.getAuthorityHints());

                // clear via null and empty list (both equivalent for trust anchors)
                claimsSet.setAuthorityHints(null);
                assertNull(claimsSet.getAuthorityHints());
                claimsSet.setAuthorityHints(Collections.emptyList());
                assertNull(claimsSet.getAuthorityHints());
        }


        @Test
        void trustAnchorHintsSetGetAndRoundtrip()
                throws Exception {
                List<EntityID> hints = Arrays.asList(
                        new EntityID("https://ta1.example.com"),
                        new EntityID("https://ta2.example.com"));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setTrustAnchorHints(hints);

                assertEquals(hints, claimsSet.getTrustAnchorHints());

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(hints, roundtripped.getTrustAnchorHints());

                // clear
                claimsSet.setTrustAnchorHints(null);
                assertNull(claimsSet.getTrustAnchorHints());
        }


        @Test
        void trustMarksSetGetAndRoundtrip()
                throws Exception {
                Subject sub = new Subject("https://rp.example.com");
                Date iat = DateUtils.nowWithSecondsPrecision();

                TrustMarkClaimsSet tmClaims1 = new TrustMarkClaimsSet(
                        new Issuer("https://tm1.example.com"), sub,
                        new TrustMarkType("https://tm.example.com/badge-1"), iat, null);
                TrustMarkClaimsSet tmClaims2 = new TrustMarkClaimsSet(
                        new Issuer("https://tm2.example.com"), sub,
                        new TrustMarkType("https://tm.example.com/badge-2"), iat, null);

                TrustMark tm1 = TrustMark.sign(tmClaims1,
                                               new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());
                TrustMark tm2 = TrustMark.sign(tmClaims2,
                                               new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());

                List<TrustMarkEntry> marks = Arrays.asList(new TrustMarkEntry(tm1), new TrustMarkEntry(tm2));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setTrustMarks(marks);

                assertEquals(2, claimsSet.getTrustMarks().size());
                assertEquals(tm1.getSignedJWT().serialize(),
                             claimsSet.getTrustMarks().get(0).getTrustMark().getSignedJWT().serialize());
                assertEquals(tm2.getSignedJWT().serialize(),
                             claimsSet.getTrustMarks().get(1).getTrustMark().getSignedJWT().serialize());

                assertEquals(2, claimsSet.getTrustMarkTypes().size());
                assertTrue(claimsSet.getTrustMarkTypes().contains(new TrustMarkType("https://tm.example.com/badge-1")));
                assertTrue(claimsSet.getTrustMarkTypes().contains(new TrustMarkType("https://tm.example.com/badge-2")));
                assertEquals(tm1.getSignedJWT().serialize(),
                             claimsSet.getTrustMarkByType(new TrustMarkType("https://tm.example.com/badge-1"))
                                      .getSignedJWT().serialize());
                assertNull(claimsSet.getTrustMarkByType(new TrustMarkType("https://tm.example.com/unknown")));

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(2, roundtripped.getTrustMarks().size());
                assertEquals(tm1.getSignedJWT().serialize(),
                             roundtripped.getTrustMarks().get(0).getTrustMark().getSignedJWT().serialize());
                assertEquals(tm2.getSignedJWT().serialize(),
                             roundtripped.getTrustMarks().get(1).getTrustMark().getSignedJWT().serialize());

                // clear
                claimsSet.setTrustMarks(null);
                assertNull(claimsSet.getTrustMarks());
        }


        @Test
        void trustMarkIssuersSetGetAndRoundtrip()
                throws Exception {
                TrustMarkType type1 = new TrustMarkType("https://tm.example.com/badge-1");
                TrustMarkType type2 = new TrustMarkType("https://tm.example.com/badge-2");

                Map<TrustMarkType, List<EntityID>> issuers = new LinkedHashMap<>();
                issuers.put(type1, Arrays.asList(
                        new EntityID("https://tm1.example.com"),
                        new EntityID("https://tm1b.example.com")));
                issuers.put(type2, Collections.singletonList(new EntityID("https://tm2.example.com")));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setTrustMarkIssuers(issuers);

                assertEquals(issuers, claimsSet.getTrustMarkIssuers());

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(issuers, roundtripped.getTrustMarkIssuers());

                // clear
                claimsSet.setTrustMarkIssuers(null);
                assertNull(claimsSet.getTrustMarkIssuers());
        }


        @Test
        void trustMarkOwnersSetGetAndRoundtrip()
                throws Exception {
                JWKSet publicJWKSet = new JWKSet(RSA_JWK).toPublicJWKSet();
                TrustMarkType type1 = new TrustMarkType("https://tm.example.com/badge-1");
                TrustMarkType type2 = new TrustMarkType("https://tm.example.com/badge-2");

                Map<TrustMarkType, TrustMarkOwner> owners = new LinkedHashMap<>();
                owners.put(type1, new TrustMarkOwner(new Subject("https://owner1.example.com"), publicJWKSet));
                owners.put(type2, new TrustMarkOwner(new Subject("https://owner2.example.com"), publicJWKSet));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setTrustMarkOwners(owners);

                assertEquals(owners, claimsSet.getTrustMarkOwners());

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(owners, roundtripped.getTrustMarkOwners());

                // clear
                claimsSet.setTrustMarkOwners(null);
                assertNull(claimsSet.getTrustMarkOwners());
        }


        @Test
        void setAndGetTrustMarkOwnerEntries()
                throws Exception {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        new Date(),
                        new Date(new Date().getTime() + 3600 * 1000L),
                        null);

                TrustMarkType type = new TrustMarkType("https://tm.example.com/type");

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();

                TrustMarkOwner owner = new TrustMarkOwner(
                        new Subject("https://tm.example.com"),
                        new JWKSet(rsaJWK.toPublicJWK()));

                TrustMarkOwnerEntry entry = new TrustMarkOwnerEntry(type, owner);

                claimsSet.setTrustMarkOwnerEntries(Collections.singletonList(entry));

                List<TrustMarkOwnerEntry> entries = claimsSet.getTrustMarkOwnerEntries();

                assertNotNull(entries);
                assertEquals(1, entries.size());

                TrustMarkOwnerEntry parsedEntry = entries.get(0);

                assertEquals(type, parsedEntry.getType());
                assertEquals(type, parsedEntry.getKey());

                assertEquals(owner, parsedEntry.getOwner());
                assertEquals(owner, parsedEntry.getValue());

                Map<TrustMarkType, TrustMarkOwner> owners = claimsSet.getTrustMarkOwners();

                assertNotNull(owners);
                assertEquals(1, owners.size());
                assertEquals(owner, owners.get(type));
        }


        @Test
        void setTrustMarkOwnersBackedByEntries()
                throws Exception {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        new Date(),
                        new Date(new Date().getTime() + 3600 * 1000L),
                        null);

                TrustMarkType type = new TrustMarkType("https://tm.example.com/type");

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();

                TrustMarkOwner owner = new TrustMarkOwner(
                        new Subject("https://tm.example.com"),
                        new JWKSet(rsaJWK.toPublicJWK()));

                Map<TrustMarkType, TrustMarkOwner> owners = new LinkedHashMap<>();
                owners.put(type, owner);

                claimsSet.setTrustMarkOwners(owners);

                List<TrustMarkOwnerEntry> entries = claimsSet.getTrustMarkOwnerEntries();

                assertNotNull(entries);
                assertEquals(1, entries.size());
                assertEquals(type, entries.get(0).getType());
                assertEquals(owner, entries.get(0).getOwner());

                Map<TrustMarkType, TrustMarkOwner> parsedOwners = claimsSet.getTrustMarkOwners();

                assertNotNull(parsedOwners);
                assertEquals(1, parsedOwners.size());
                assertEquals(owner, parsedOwners.get(type));
        }


        @Test
        void setTrustMarkOwnerEntriesNullRemovesClaim()
                throws Exception {

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                        new EntityID("https://rp.example.com"),
                        new Date(),
                        new Date(new Date().getTime() + 3600 * 1000L),
                        null);

                TrustMarkType type = new TrustMarkType("https://tm.example.com/type");

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyIDFromThumbprint(true)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();

                TrustMarkOwner owner = new TrustMarkOwner(
                        new Subject("https://tm.example.com"),
                        new JWKSet(rsaJWK.toPublicJWK()));

                claimsSet.setTrustMarkOwnerEntries(Collections.singletonList(new TrustMarkOwnerEntry(type, owner)));

                assertNotNull(claimsSet.getClaim(EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME));

                claimsSet.setTrustMarkOwnerEntries(null);

                assertNull(claimsSet.getClaim(EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME));
                assertNull(claimsSet.getTrustMarkOwnerEntries());
                assertNull(claimsSet.getTrustMarkOwners());
        }
}
