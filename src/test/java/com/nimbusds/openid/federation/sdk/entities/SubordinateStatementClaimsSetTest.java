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
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataParameterPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.SubsetOfOperator;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class SubordinateStatementClaimsSetTest {


        private static final String ISS_VALUE = "https://int.example.com";


        private static final String SUB_VALUE = "https://rp.example.com";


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
                assertEquals("iss", SubordinateStatementClaimsSet.ISS_CLAIM_NAME);
                assertEquals("sub", SubordinateStatementClaimsSet.SUB_CLAIM_NAME);
                assertEquals("iat", SubordinateStatementClaimsSet.IAT_CLAIM_NAME);
                assertEquals("exp", SubordinateStatementClaimsSet.EXP_CLAIM_NAME);
                assertEquals("jwks", SubordinateStatementClaimsSet.JWKS_CLAIM_NAME);
                assertEquals("metadata", SubordinateStatementClaimsSet.METADATA_CLAIM_NAME);
                assertEquals("crit", SubordinateStatementClaimsSet.CRIT_CLAIM_NAME);
                assertEquals("constraints", SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME);
                assertEquals("metadata_policy", SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME);
                assertEquals("metadata_policy_crit", SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME);
                assertEquals("source_endpoint", SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME);

                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.ISS_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.SUB_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.IAT_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.EXP_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.JWKS_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.METADATA_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.CRIT_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getStandardClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME));

                assertTrue(SubordinateStatementClaimsSet.getRequiredClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.ISS_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getRequiredClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.SUB_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getRequiredClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.IAT_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getRequiredClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.EXP_CLAIM_NAME));
                assertTrue(SubordinateStatementClaimsSet.getRequiredClaimNames()
                                                        .contains(SubordinateStatementClaimsSet.JWKS_CLAIM_NAME));

                try {
                        SubordinateStatementClaimsSet.getStandardClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }

                try {
                        SubordinateStatementClaimsSet.getRequiredClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void invalidJWTClaimsSet() {
                try {
                        new SubordinateStatementClaimsSet(new JWTClaimsSet.Builder().build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }


        @Test
        void constructorRejectsJwksWithPrivateKeys() {

                try {
                        new SubordinateStatementClaimsSet(
                                new EntityID(ISS_VALUE),
                                new EntityID(SUB_VALUE),
                                new Date(),
                                new Date(),
                                JWK_SET);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The jwks must contain public keys only", e.getMessage());
                }
        }


        @Test
        void constructorRejectNullIssuerAsEntityID() {
                assertThrows(NullPointerException.class, ()->{
                        new SubordinateStatementClaimsSet(
                                null,
                                new EntityID(SUB_VALUE),
                                new Date(),
                                new Date(),
                                JWK_SET.toPublicJWKSet());
                });
        }


        @Test
        void constructorRejectNullSubjectAsEntityID() {
                assertThrows(NullPointerException.class, ()->{
                        new SubordinateStatementClaimsSet(
                                new EntityID(ISS_VALUE),
                                null,
                                new Date(),
                                new Date(),
                                JWK_SET.toPublicJWKSet());
                });
        }


        @Test
        void constructorRejectNullIatTime() {
                assertThrows(NullPointerException.class, ()->{
                        new SubordinateStatementClaimsSet(
                                new EntityID(ISS_VALUE),
                                new EntityID(SUB_VALUE),
                                null,
                                new Date(),
                                JWK_SET.toPublicJWKSet());
                });
        }


        @Test
        void constructorRejectNullExpTime() {
                assertThrows(NullPointerException.class, ()->{
                        new SubordinateStatementClaimsSet(
                                new EntityID(ISS_VALUE),
                                new EntityID(SUB_VALUE),
                                new Date(),
                                null,
                                JWK_SET.toPublicJWKSet());
                });
        }


        @Test
        void constructorRejectNullJwks() {
                assertThrows(NullPointerException.class, ()->{
                        new SubordinateStatementClaimsSet(
                                new EntityID(ISS_VALUE),
                                new EntityID(SUB_VALUE),
                                new Date(),
                                new Date(),
                                null);
                });
        }


        @Test
        void constructorRejectSameIssAndSub() {
                try {
                        new SubordinateStatementClaimsSet(
                                new EntityID(ISS_VALUE),
                                new EntityID(ISS_VALUE),
                                new Date(),
                                new Date(),
                                JWK_SET.toPublicJWKSet());
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The iss and sub must be different", e.getMessage());
                }
        }


        @Test
        void minimal() {
                Date issDate = DateUtils.nowWithSecondsPrecision();
                Date expDate = DateUtils.fromSecondsSinceEpoch(issDate.getTime() / 1000 + 60 * 60 * 1000);

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        new EntityID(ISS_VALUE),
                        new EntityID(SUB_VALUE),
                        issDate,
                        expDate,
                        JWK_SET.toPublicJWKSet());

                assertEquals(ISS_VALUE, claimsSet.getIssuer().getValue());
                assertEquals(SUB_VALUE, claimsSet.getSubject().getValue());
                assertEquals(issDate, claimsSet.getIssueTime());
                assertEquals(expDate, claimsSet.getExpirationTime());
                assertEquals(JWK_SET.toJSONObject(), claimsSet.getJWKSet().toJSONObject());
        }


        @Test
        void isWithinValidityWindow() {

                Date now = DateUtils.nowWithSecondsPrecision();
                Date iat = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) - 1);
                Date exp = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(now) + 3600);

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(
                        new EntityID(ISS_VALUE),
                        new EntityID(SUB_VALUE),
                        iat,
                        exp,
                        JWK_SET.toPublicJWKSet());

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


        /**
         * Returns a JWT claims set builder pre-populated with the minimum required claims for a
         * valid subordinate statement: iss != sub, iat, exp and a public jwks.
         */
        private static JWTClaimsSet.Builder validClaimsBuilder() {
                JWKSet publicJWKSet = new JWKSet(RSA_JWK).toPublicJWKSet();
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 60 * 60 * 1000);
                return new JWTClaimsSet.Builder()
                        .issuer(ISS_VALUE)
                        .subject(SUB_VALUE)
                        .issueTime(iat)
                        .expirationTime(exp)
                        .claim(SubordinateStatementClaimsSet.JWKS_CLAIM_NAME, publicJWKSet.toJSONObject());
        }


        @Test
        void validateHappyPath()
                throws Exception {
                JWKSet publicJWKSet = new JWKSet(RSA_JWK).toPublicJWKSet();
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 60 * 60 * 1000);

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .issuer(ISS_VALUE)
                        .subject(SUB_VALUE)
                        .issueTime(iat)
                        .expirationTime(exp)
                        .claim(SubordinateStatementClaimsSet.JWKS_CLAIM_NAME, publicJWKSet.toJSONObject())
                        .build();

                SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(jwtClaimsSet);

                assertEquals(new Issuer(ISS_VALUE), claimsSet.getIssuer());
                assertEquals(new Subject(SUB_VALUE), claimsSet.getSubject());
                assertEquals(new EntityID(ISS_VALUE), claimsSet.getIssuerEntityID());
                assertEquals(new EntityID(SUB_VALUE), claimsSet.getSubjectEntityID());
                assertEquals(iat, claimsSet.getIssueTime());
                assertEquals(exp, claimsSet.getExpirationTime());
                assertEquals(publicJWKSet.toJSONObject(), claimsSet.getJWKSet().toJSONObject());
        }


        @Test
        void validateIssAndSubEqual() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .subject(ISS_VALUE)
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The iss and sub must be different", e.getMessage());
                }
        }


        @Test
        void validateInvalidConstraints() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME, "not-an-object")
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + SubordinateStatementClaimsSet.CONSTRAINTS_CLAIM_NAME, e.getMessage());
                }
        }


        @Test
        void validateInvalidMetadataPolicy() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME, "not-an-object")
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + SubordinateStatementClaimsSet.METADATA_POLICY_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateInvalidMetadataPolicyCrit() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME, "not-a-list")
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateInvalidSourceEndpoint() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME, 123)
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid " + SubordinateStatementClaimsSet.SOURCE_ENDPOINT_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsAuthorityHintsClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME,
                               Collections.singletonList("https://anchor.example.com"))
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Subordinate statement must not include "
                                             + EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsTrustAnchorHintsClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME,
                               Collections.singletonList("https://anchor.example.com"))
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Subordinate statement must not include "
                                             + EntityConfigurationClaimsSet.TRUST_ANCHOR_HINTS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsTrustMarksClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME, Collections.emptyList())
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Subordinate statement must not include "
                                             + EntityConfigurationClaimsSet.TRUST_MARKS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsTrustMarkIssuersClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME, new JSONObject())
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Subordinate statement must not include "
                                             + EntityConfigurationClaimsSet.TRUST_MARK_ISSUERS_CLAIM_NAME,
                                     e.getMessage());
                }
        }


        @Test
        void validateRejectsTrustMarkOwnersClaim() {
                JWTClaimsSet jwtClaimsSet = validClaimsBuilder()
                        .claim(EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME, new JSONObject())
                        .build();
                try {
                        new SubordinateStatementClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Subordinate statement must not include "
                                             + EntityConfigurationClaimsSet.TRUST_MARK_OWNERS_CLAIM_NAME,
                                     e.getMessage());
                }
        }

        // -- set/get + JWT serialisation/parsing roundtrip --


        /**
         * Returns a fresh, minimally-valid {@link SubordinateStatementClaimsSet} that can be
         * mutated via setters and then roundtripped through
         * {@link SubordinateStatementClaimsSet#toJWTClaimsSet()} +
         * {@code new SubordinateStatementClaimsSet(JWTClaimsSet)}.
         */
        private static SubordinateStatementClaimsSet newValidClaimsSet() {
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 60 * 60 * 1000);
                return new SubordinateStatementClaimsSet(
                        new EntityID(ISS_VALUE),
                        new EntityID(SUB_VALUE),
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

                SubordinateStatementClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setMetadata(EntityType.OPENID_RELYING_PARTY, rpMetadata);

                assertEquals(rpMetadata, claimsSet.getMetadata(EntityType.OPENID_RELYING_PARTY));

                SubordinateStatementClaimsSet roundtripped = new SubordinateStatementClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(rpMetadata, roundtripped.getMetadata(EntityType.OPENID_RELYING_PARTY));

                // clear
                claimsSet.setMetadata(EntityType.OPENID_RELYING_PARTY, null);
                assertNull(claimsSet.getMetadata(EntityType.OPENID_RELYING_PARTY));
        }


        @Test
        void critSetGetAndRoundtrip()
                throws Exception {
                Set<String> crit = new HashSet<>(Arrays.asList("jti", "custom_claim"));

                SubordinateStatementClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setCriticalExtensionClaims(crit);

                assertEquals(crit, claimsSet.getCriticalExtensionClaims());

                SubordinateStatementClaimsSet roundtripped = new SubordinateStatementClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(crit, roundtripped.getCriticalExtensionClaims());

                // clear via empty set
                claimsSet.setCriticalExtensionClaims(Collections.emptySet());
                assertNull(claimsSet.getCriticalExtensionClaims());
        }


        @Test
        void constraintsSetGetAndRoundtrip()
                throws Exception {
                Constraints constraints = new Constraints(2);

                SubordinateStatementClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setConstraints(constraints);

                assertEquals(2, claimsSet.getConstraints().getMaxPathLength());

                SubordinateStatementClaimsSet roundtripped = new SubordinateStatementClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(constraints.toJSONObject(), roundtripped.getConstraints().toJSONObject());

                // clear
                claimsSet.setConstraints(null);
                assertNull(claimsSet.getConstraints());
        }


        @Test
        void metadataPolicySetGetAndRoundtrip()
                throws Exception {
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("RS256", "ES256"));
                MetadataParameterPolicy paramPolicy = new MetadataParameterPolicy(
                        "id_token_signing_alg_values_supported", subsetOf);
                MetadataPolicy policy = new MetadataPolicy(Collections.singleton(paramPolicy));

                SubordinateStatementClaimsSet claimsSet = newValidClaimsSet();
                assertTrue(claimsSet.getMetadataPolicyEntityTypes().isEmpty());
                claimsSet.setMetadataPolicy(EntityType.OPENID_PROVIDER, policy);

                assertEquals(Collections.singleton(EntityType.OPENID_PROVIDER),
                             claimsSet.getMetadataPolicyEntityTypes());

                assertEquals(policy.toJSONObject(),
                             claimsSet.getMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());

                SubordinateStatementClaimsSet roundtripped = new SubordinateStatementClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(policy.toJSONObject(),
                             roundtripped.getMetadataPolicy(EntityType.OPENID_PROVIDER).toJSONObject());

                // clear
                claimsSet.setMetadataPolicy(EntityType.OPENID_PROVIDER, null);
                assertNull(claimsSet.getMetadataPolicy(EntityType.OPENID_PROVIDER));
        }


        @Test
        void metadataPolicyCritSetGetAndRoundtrip()
                throws Exception {
                Set<OperatorName> critOperators = new HashSet<>(Arrays.asList(
                        SubsetOfOperator.NAME,
                        new OperatorName("custom_op")));

                SubordinateStatementClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setCriticalMetadataPolicyExtensions(critOperators);

                assertEquals(critOperators, claimsSet.getCriticalMetadataPolicyExtensions());

                SubordinateStatementClaimsSet roundtripped = new SubordinateStatementClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(critOperators, roundtripped.getCriticalMetadataPolicyExtensions());

                // clear via empty set
                claimsSet.setCriticalMetadataPolicyExtensions(Collections.emptySet());
                assertNull(claimsSet.getCriticalMetadataPolicyExtensions());
        }


        @Test
        void sourceEndpointSetGetAndRoundtrip()
                throws Exception {
                URI sourceURI = URI.create("https://feide.no/federation_api/fetch");

                SubordinateStatementClaimsSet claimsSet = newValidClaimsSet();
                claimsSet.setSourceEndpointURI(sourceURI);

                assertEquals(sourceURI, claimsSet.getSourceEndpointURI());

                SubordinateStatementClaimsSet roundtripped = new SubordinateStatementClaimsSet(
                        claimsSet.toJWTClaimsSet());
                assertEquals(sourceURI, roundtripped.getSourceEndpointURI());

                // clear
                claimsSet.setSourceEndpointURI(null);
                assertNull(claimsSet.getSourceEndpointURI());
        }
}
