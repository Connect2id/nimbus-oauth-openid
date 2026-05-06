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

package com.nimbusds.openid.federation.sdk.registration;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.client.ClientInformation;
import com.nimbusds.oauth2.sdk.client.ClientMetadata;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.registration.ExplicitClientRegistrationClaimsSet;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Map;


public class ExplicitClientRegistrationClaimsSetTest extends TestCase {

        private static final Issuer ISS = new Issuer("https://op.c2id.com");

        private static final Subject SUB = new Subject("https://rp.c2id.com");

        private static final Date IAT = DateUtils.nowWithSecondsPrecision();

        private static final Date EXP = new Date(IAT.getTime() + 3600_1000);

        private static final EntityID TRUST_ANCHOR_ID = new EntityID("https://ta.example.com");

        private static final EntityID AUTHORITY_HINT = new EntityID("https://int.example.com");

        private static final JWKSet JWK_SET;

        static {
                try {
                        RSAKey rsaJWK = new RSAKeyGenerator(2048)
                                .keyIDFromThumbprint(true)
                                .keyUse(KeyUse.SIGNATURE)
                                .generate();
                        JWK_SET = new JWKSet(rsaJWK.toPublicJWK());
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }
        }


        public void testConstants() {

                assertEquals("trust_anchor_id", ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_ID_CLAIM_NAME);
        }


        public void testStandardClaimNames() {

                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.ISS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.SUB_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.IAT_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.EXP_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.JWKS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.AUD_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_ID_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.CRIT_CLAIM_NAME));
                assertEquals(10, ExplicitClientRegistrationClaimsSet.getStandardClaimNames().size());

                try {
                        ExplicitClientRegistrationClaimsSet.getStandardClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        public void testRequiredClaimNames() {

                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.ISS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.SUB_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.IAT_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.EXP_CLAIM_NAME));;
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.AUD_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_ID_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME));
                assertEquals(8, ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().size());

                try {
                        ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().add("test");
                        fail();
                } catch (UnsupportedOperationException e) {
                        assertNull(e.getMessage());
                }
        }


        private static OIDCClientMetadata createRPMetadata() {

                OIDCClientMetadata rpMetadata = new OIDCClientMetadata();
                rpMetadata.setRedirectionURI(URI.create("https://example.com"));
                rpMetadata.applyDefaults();
                return rpMetadata;
        }


        private static OIDCClientInformation createRPInfo(final Subject clientID) {
                return new OIDCClientInformation(
                        new ClientID(clientID),
                        IAT,
                        createRPMetadata(),
                        new Secret()
                );
        }


        private static ClientMetadata createClientMetadata() {

                ClientMetadata rpMetadata = new ClientMetadata();
                rpMetadata.setRedirectionURI(URI.create("https://example.com"));
                rpMetadata.applyDefaults();
                return rpMetadata;
        }


        private static ClientInformation createClientInfo(final Subject clientID) {
                return new ClientInformation(
                        new ClientID(clientID),
                        IAT,
                        createClientMetadata(),
                        new Secret()
                );
        }


        public void testForRP()
                throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                assertEquals(ISS, claims.getIssuer());
                assertEquals(SUB, claims.getSubject());
                assertEquals(IAT, claims.getIssueTime());
                assertEquals(EXP, claims.getExpirationTime());
                assertNull(claims.getJWKSet());
                assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchorID());
                assertEquals(Collections.singletonList(AUTHORITY_HINT), claims.getAuthorityHints());
                assertEquals(rpInfo.toJSONObject(), claims.getRPInformation().toJSONObject());
                assertNull(claims.getClientInformation());
                assertNull(claims.getCriticalMetadataPolicyExtensions());
                assertFalse(claims.isEntityConfiguration());
                assertTrue(claims.hasMetadata());

                // output
                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(EXP, jwtClaimsSet.getExpirationTime());
                assertEquals(Audience.toStringList(new Audience(SUB).toSingleAudienceList()), jwtClaimsSet.getAudience());
                assertEquals(TRUST_ANCHOR_ID.getValue(), jwtClaimsSet.getStringClaim("trust_anchor_id"));
                assertEquals(Collections.singletonList(AUTHORITY_HINT.getValue()), jwtClaimsSet.getStringListClaim("authority_hints"));

                Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
                assertEquals(rpInfo.toJSONObject(), com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, EntityType.OPENID_RELYING_PARTY.getValue()));
                assertEquals(1, metadata.size());

                assertEquals(8, jwtClaimsSet.getClaims().size());


                // parse
                claims = new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);

                assertEquals(ISS, claims.getIssuer());
                assertEquals(SUB, claims.getSubject());
                assertEquals(IAT, claims.getIssueTime());
                assertEquals(EXP, claims.getExpirationTime());
                assertNull(claims.getJWKSet());
                assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchorID());
                assertEquals(Collections.singletonList(AUTHORITY_HINT), claims.getAuthorityHints());
                assertEquals(rpInfo.toJSONObject(), claims.getRPInformation().toJSONObject());
                assertNull(claims.getClientInformation());
                assertNull(claims.getCriticalMetadataPolicyExtensions());
        }


        public void testForOAuthClient()
                throws Exception {

                ClientInformation clientInfo = createClientInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, clientInfo
                );

                assertEquals(ISS, claims.getIssuer());
                assertEquals(SUB, claims.getSubject());
                assertEquals(IAT, claims.getIssueTime());
                assertEquals(EXP, claims.getExpirationTime());
                assertNull(claims.getJWKSet());
                assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchorID());
                assertEquals(Collections.singletonList(AUTHORITY_HINT), claims.getAuthorityHints());
                assertEquals(clientInfo.toJSONObject(), claims.getClientInformation().toJSONObject());
                assertNull(claims.getRPInformation());
                assertNull(claims.getCriticalMetadataPolicyExtensions());
                assertFalse(claims.isEntityConfiguration());
                assertTrue(claims.hasMetadata());

                // output
                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(EXP, jwtClaimsSet.getExpirationTime());
                assertEquals(Audience.toStringList(new Audience(SUB).toSingleAudienceList()), jwtClaimsSet.getAudience());
                assertEquals(TRUST_ANCHOR_ID.getValue(), jwtClaimsSet.getStringClaim("trust_anchor_id"));
                assertEquals(Collections.singletonList(AUTHORITY_HINT.getValue()), jwtClaimsSet.getStringListClaim("authority_hints"));

                Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
                assertEquals(clientInfo.toJSONObject(), com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, EntityType.OAUTH_CLIENT.getValue()));
                assertEquals(1, metadata.size());

                assertEquals(8, jwtClaimsSet.getClaims().size());


                // parse
                claims = new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);

                assertEquals(ISS, claims.getIssuer());
                assertEquals(SUB, claims.getSubject());
                assertEquals(IAT, claims.getIssueTime());
                assertEquals(EXP, claims.getExpirationTime());
                assertNull(claims.getJWKSet());
                assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchorID());
                assertEquals(Collections.singletonList(AUTHORITY_HINT), claims.getAuthorityHints());
                assertEquals(clientInfo.toJSONObject(), claims.getClientInformation().toJSONObject());
                assertNull(claims.getRPInformation());
                assertNull(claims.getCriticalMetadataPolicyExtensions());
        }


        public void testWithJWKSet()
                throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );
                claims.setJWKSet(JWK_SET);

                assertEquals(JWK_SET, claims.getJWKSet());

                // output
                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(EXP, jwtClaimsSet.getExpirationTime());
                assertEquals(Audience.toStringList(new Audience(SUB).toSingleAudienceList()), jwtClaimsSet.getAudience());
                assertEquals(TRUST_ANCHOR_ID.getValue(), jwtClaimsSet.getStringClaim("trust_anchor_id"));
                assertEquals(Collections.singletonList(AUTHORITY_HINT.getValue()), jwtClaimsSet.getStringListClaim("authority_hints"));

                Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
                assertEquals(rpInfo.toJSONObject(), com.nimbusds.jose.util.JSONObjectUtils.getJSONObject(metadata, EntityType.OPENID_RELYING_PARTY.getValue()));
                assertEquals(1, metadata.size());

                assertEquals(JWK_SET.toJSONObject(), jwtClaimsSet.getJSONObjectClaim("jwks"));

                assertEquals(9, jwtClaimsSet.getClaims().size());


                // parse
                claims = new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);

                assertEquals(ISS, claims.getIssuer());
                assertEquals(SUB, claims.getSubject());
                assertEquals(IAT, claims.getIssueTime());
                assertEquals(EXP, claims.getExpirationTime());
                assertEquals(JWK_SET, claims.getJWKSet());
                assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchorID());
                assertEquals(Collections.singletonList(AUTHORITY_HINT), claims.getAuthorityHints());
                assertEquals(rpInfo.toJSONObject(), claims.getRPInformation().toJSONObject());
                assertNull(claims.getClientInformation());
                assertNull(claims.getCriticalMetadataPolicyExtensions());
        }


        public void testValidate_invalidAud() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                // break aud
                claims.setAudience((Audience) null);

                try {
                        claims.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid aud", e.getMessage());
                }

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .audience((String) null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid aud", e.getMessage());
                }
        }


        public void testValidate_invalidTrustAnchorID() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                // break trust_anchor_id
                claims.setClaim(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_ID_CLAIM_NAME, null);

                try {
                        claims.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_anchor_id", e.getMessage());
                }

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_ID_CLAIM_NAME, null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_anchor_id", e.getMessage());
                }
        }


        public void testValidate_invalidTrustAuthorityHints() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                // break authority_hints
                claims.setClaim(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME, null);

                try {
                        claims.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid authority_hints", e.getMessage());
                }

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME, null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid authority_hints", e.getMessage());
                }
        }


        public void testValidate_invalidTrustAuthorityHints_greaterThanOne() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                // break authority_hints
                claims.setClaim(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME,
                        Arrays.asList(AUTHORITY_HINT.getValue(), AUTHORITY_HINT.getValue()));

                try {
                        claims.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("The authority_hints must contain exactly one entity ID", e.getMessage());
                }

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME,
                                Arrays.asList(AUTHORITY_HINT.getValue(), AUTHORITY_HINT.getValue()))
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The authority_hints must contain exactly one entity ID", e.getMessage());
                }
        }


        public void testValidate_missingMetadata() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                // break metadata
                claims.setClaim(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME, null);

                try {
                        claims.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing client registration metadata", e.getMessage());
                }

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME, null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing client registration metadata", e.getMessage());
                }
        }


        public void testGetTrustAnchorID_parseException() {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                claims.setClaim(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_ID_CLAIM_NAME, new JSONObject()); // illegal

                assertNull(claims.getTrustAnchorID());
        }


        public void testGetRPInformation_parseException() {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                claims.setMetadata(EntityType.OPENID_RELYING_PARTY, new JSONObject()); // illegal

                assertNull(claims.getRPInformation());
        }


        public void testGetClientInformation_parseException() {

                ClientInformation clientInfo = createClientInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, clientInfo
                );

                claims.setMetadata(EntityType.OAUTH_CLIENT, new JSONObject()); // illegal

                assertNull(claims.getClientInformation());
        }
}
