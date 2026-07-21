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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMark;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkEntry;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkOwner;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import com.nimbusds.jwt.util.DateUtils;
import net.minidev.json.JSONObject;

import org.junit.Test;
import static org.junit.Assert.*;

public class EntityConfigurationClaimsSetTest {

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
        public void testClaimNames() {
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
        public void testInvalidJWTClaimsSet() {

                try {
                        new EntityConfigurationClaimsSet(new JWTClaimsSet.Builder().build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullIssuerSubject_asEntityID() {

                new EntityConfigurationClaimsSet(
                                (EntityID) null,
                                new Date(),
                                new Date(),
                                JWK_SET.toPublicJWKSet());
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullIatTime() {

                new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                null,
                                new Date(),
                                JWK_SET.toPublicJWKSet());
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullExpTime() {

                new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                new Date(),
                                null,
                                JWK_SET.toPublicJWKSet());
        }

        @Test
        public void testConstructor_allowsNullJwks() {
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
        public void testConstructor_rejectsJwksWithPrivateKeys() {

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
        public void testMinimal() {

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
        public void testIsWithinValidityWindow() {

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
        public void testIsWithinValidityWindow_optionalIatAndExp() {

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
         * Returns a JWT claims set builder pre-populated with the minimum required
         * claims for a valid entity configuration: iss == sub, iat, exp and a public
         * jwks.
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
        public void testValidate_happyPath() throws ParseException {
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
        public void testValidate_issAndSubMismatch() {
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
        public void testValidate_invalidAuthorityHints() {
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
        public void testValidate_invalidTrustAnchorHints() {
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
        public void testValidate_invalidTrustMarks() {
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
        public void testValidate_invalidTrustMarkIssuers() {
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
        public void testValidate_invalidTrustMarkOwners() {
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
        public void testValidate_rejectsConstraintsClaim() {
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
        public void testValidate_rejectsMetadataPolicyClaim() {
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
        public void testValidate_rejectsMetadataPolicyCritClaim() {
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
        public void testValidate_rejectsSourceEndpointClaim() {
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
         * Returns a fresh, minimally-valid {@link EntityConfigurationClaimsSet} that
         * can be mutated via setters and then roundtripped through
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
        public void testMetadata_setGetAndRoundtrip() throws ParseException {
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
        public void testFederationEntityMetadata_setGetAndRoundtrip() throws ParseException {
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
        public void testCrit_setGetAndRoundtrip() throws ParseException {
                Set<String> crit = new HashSet<>(Arrays.asList("jti", "custom_claim"));

                EntityConfigurationClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setCriticalExtensionClaims(crit);

                assertEquals(crit, claimsSet.getCriticalExtensionClaims());

                EntityConfigurationClaimsSet roundtripped = new EntityConfigurationClaimsSet(
                                claimsSet.toJWTClaimsSet());
                assertEquals(crit, roundtripped.getCriticalExtensionClaims());

                // clear via empty set
                claimsSet.setCriticalExtensionClaims(Collections.<String>emptySet());
                assertNull(claimsSet.getCriticalExtensionClaims());
        }

        @Test
        public void testAuthorityHints_setGetAndRoundtrip() throws ParseException {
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
                claimsSet.setAuthorityHints(Collections.<EntityID>emptyList());
                assertNull(claimsSet.getAuthorityHints());
        }

        @Test
        public void testTrustAnchorHints_setGetAndRoundtrip() throws ParseException {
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
        public void testTrustMarks_setGetAndRoundtrip() throws ParseException, JOSEException {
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
        public void testTrustMarkIssuers_setGetAndRoundtrip() throws ParseException {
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
        public void testTrustMarkOwners_setGetAndRoundtrip() throws ParseException {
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
}
