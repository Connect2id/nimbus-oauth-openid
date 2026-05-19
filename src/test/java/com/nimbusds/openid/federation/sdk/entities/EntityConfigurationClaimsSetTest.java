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

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import com.nimbusds.jwt.util.DateUtils;
import net.minidev.json.JSONObject;

import org.junit.Test;
import static org.junit.Assert.*;

public class EntityConfigurationClaimsSetTest {

        private static RSAKey RSA_JWK;
        private static JWKSet JWK_SET;

        static {
                try {
                        RSA_JWK = new RSAKeyGenerator(4096)
                                        .keyIDFromThumbprint(true)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .generate();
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
        public void testInvalidJWTClaimsSet() throws ParseException {

                try {
                        new EntityConfigurationClaimsSet(new JWTClaimsSet.Builder().build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullIssuerSubject_asEntityID() {
                JWK_SET = new JWKSet(RSA_JWK);
                new EntityConfigurationClaimsSet(
                                (EntityID) null,
                                new Date(),
                                new Date(),
                                JWK_SET.toPublicJWKSet());
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullIatTime() {
                JWK_SET = new JWKSet(RSA_JWK);
                new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                null,
                                new Date(),
                                JWK_SET.toPublicJWKSet());
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullExpTime() {
                JWK_SET = new JWKSet(RSA_JWK);
                new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                new Date(),
                                null,
                                JWK_SET.toPublicJWKSet());
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_rejectNullJwks() {
                JWK_SET = new JWKSet(RSA_JWK);
                new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                new Date(),
                                null,
                                JWK_SET.toPublicJWKSet());
        }

        @Test
        public void testMinimal() {
                JWK_SET = new JWKSet(RSA_JWK);
                Date issDate = DateUtils.nowWithSecondsPrecision();
                Date expDate = DateUtils.fromSecondsSinceEpoch(issDate.getTime() / 1000 + 60 * 60 * 1000);

                EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(
                                new EntityID("https://rp.example.com"),
                                issDate,
                                expDate,
                                JWK_SET.toPublicJWKSet());

                assertEquals(new EntityID("https://rp.example.com").getValue(), claimsSet.getIssuer().getValue());
                assertEquals(new EntityID("https://rp.example.com").getValue(), claimsSet.getSubject().getValue());
                assertEquals(issDate, claimsSet.getIssueTime());
                assertEquals(expDate, claimsSet.getExpirationTime());
                assertEquals(JWK_SET.toJSONObject(), claimsSet.getJWKSet().toJSONObject());
        }

        /**
         * Returns a JWT claims set builder pre-populated with the minimum
         * required claims for a valid entity configuration: iss == sub, iat,
         * exp and a public jwks.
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
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 60 * 60 * 1000);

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
}
