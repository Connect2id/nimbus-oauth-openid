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

package com.nimbusds.openid.federation.sdk.registration;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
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
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import net.minidev.json.JSONObject;
import org.junit.Test;

import java.net.URI;
import java.util.*;

import static org.junit.Assert.*;


public class ExplicitClientRegistrationStatementClaimsSetTest {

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


        @Test
        public void testConstants() {

                assertEquals("trust_anchor", ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_CLAIM_NAME);
        }


        @Test
        public void testStandardClaimNames() {

                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.ISS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.SUB_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.IAT_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.EXP_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.JWKS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.AUD_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getStandardClaimNames().contains(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_CLAIM_NAME));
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


        @Test
        public void testRequiredClaimNames() {

                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.ISS_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.SUB_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.IAT_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.EXP_CLAIM_NAME));;
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.AUD_CLAIM_NAME));
                assertTrue(ExplicitClientRegistrationClaimsSet.getRequiredClaimNames().contains(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_CLAIM_NAME));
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


        @Test
        public void testForRP()
                throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                for (ExplicitClientRegistrationClaimsSet claims: Arrays.asList(
                        new ExplicitClientRegistrationClaimsSet(
                                ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                        ),
                        new ExplicitClientRegistrationClaimsSet(
                                new EntityID(ISS), new EntityID(SUB), IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                        ))) {

                        assertEquals(ISS, claims.getIssuer());
                        assertEquals(SUB, claims.getSubject());
                        assertEquals(IAT, claims.getIssueTime());
                        assertEquals(EXP, claims.getExpirationTime());
                        assertNull(claims.getJWKSet());
                        assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                        assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchor());
                        assertEquals(AUTHORITY_HINT, claims.getAuthorityHint());
                        assertEquals(rpInfo.toJSONObject(), claims.getRPInformation().toJSONObject());
                        assertNull(claims.getClientInformation());

                        // output
                        JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                        assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                        assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                        assertEquals(IAT, jwtClaimsSet.getIssueTime());
                        assertEquals(EXP, jwtClaimsSet.getExpirationTime());
                        assertEquals(Audience.toStringList(new Audience(SUB).toSingleAudienceList()), jwtClaimsSet.getAudience());
                        assertEquals(TRUST_ANCHOR_ID.getValue(), jwtClaimsSet.getStringClaim("trust_anchor"));
                        assertEquals(Collections.singletonList(AUTHORITY_HINT.getValue()), jwtClaimsSet.getStringListClaim("authority_hints"));

                        Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
                        assertEquals(rpInfo.toJSONObject(), JSONObjectUtils.getJSONObject(metadata, EntityType.OPENID_RELYING_PARTY.getValue()));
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
                        assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchor());
                        assertEquals(AUTHORITY_HINT, claims.getAuthorityHint());
                        assertEquals(rpInfo.toJSONObject(), claims.getRPInformation().toJSONObject());
                        assertNull(claims.getClientInformation());
                }
        }


        @Test
        public void testForOAuthClient()
                throws Exception {

                ClientInformation clientInfo = createClientInfo(SUB);

                for (ExplicitClientRegistrationClaimsSet claims: Arrays.asList(
                        new ExplicitClientRegistrationClaimsSet(
                                ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, clientInfo
                        ),
                        new ExplicitClientRegistrationClaimsSet(
                                new EntityID(ISS), new EntityID(SUB), IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, clientInfo
                        )
                )) {

                        assertEquals(ISS, claims.getIssuer());
                        assertEquals(SUB, claims.getSubject());
                        assertEquals(IAT, claims.getIssueTime());
                        assertEquals(EXP, claims.getExpirationTime());
                        assertNull(claims.getJWKSet());
                        assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                        assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchor());
                        assertEquals(AUTHORITY_HINT, claims.getAuthorityHint());
                        assertEquals(clientInfo.toJSONObject(), claims.getClientInformation().toJSONObject());
                        assertNull(claims.getRPInformation());

                        // output
                        JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                        assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                        assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                        assertEquals(IAT, jwtClaimsSet.getIssueTime());
                        assertEquals(EXP, jwtClaimsSet.getExpirationTime());
                        assertEquals(Audience.toStringList(new Audience(SUB).toSingleAudienceList()), jwtClaimsSet.getAudience());
                        assertEquals(TRUST_ANCHOR_ID.getValue(), jwtClaimsSet.getStringClaim("trust_anchor"));
                        assertEquals(Collections.singletonList(AUTHORITY_HINT.getValue()), jwtClaimsSet.getStringListClaim("authority_hints"));

                        Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
                        assertEquals(clientInfo.toJSONObject(), JSONObjectUtils.getJSONObject(metadata, EntityType.OAUTH_CLIENT.getValue()));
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
                        assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchor());
                        assertEquals(AUTHORITY_HINT, claims.getAuthorityHint());
                        assertEquals(clientInfo.toJSONObject(), claims.getClientInformation().toJSONObject());
                        assertNull(claims.getRPInformation());
                }
        }


        @Test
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
                assertEquals(TRUST_ANCHOR_ID.getValue(), jwtClaimsSet.getStringClaim("trust_anchor"));
                assertEquals(Collections.singletonList(AUTHORITY_HINT.getValue()), jwtClaimsSet.getStringListClaim("authority_hints"));

                Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
                assertEquals(rpInfo.toJSONObject(), JSONObjectUtils.getJSONObject(metadata, EntityType.OPENID_RELYING_PARTY.getValue()));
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
                assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchor());
                assertEquals(AUTHORITY_HINT, claims.getAuthorityHint());
                assertEquals(rpInfo.toJSONObject(), claims.getRPInformation().toJSONObject());
                assertNull(claims.getClientInformation());
        }


        @Test
        public void testWithCrit()
                throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                assertNull(claims.getCriticalExtensionClaims());

                Set<String> crit = Collections.unmodifiableSet(new HashSet<>(Arrays.asList("crit_1", "crit_2")));
                claims.setCriticalExtensionClaims(crit);
                assertEquals(crit, claims.getCriticalExtensionClaims());

                // output
                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(EXP, jwtClaimsSet.getExpirationTime());
                assertEquals(Audience.toStringList(new Audience(SUB).toSingleAudienceList()), jwtClaimsSet.getAudience());
                assertEquals(TRUST_ANCHOR_ID.getValue(), jwtClaimsSet.getStringClaim("trust_anchor"));
                assertEquals(Collections.singletonList(AUTHORITY_HINT.getValue()), jwtClaimsSet.getStringListClaim("authority_hints"));

                Map<String, Object> metadata = jwtClaimsSet.getJSONObjectClaim("metadata");
                assertEquals(rpInfo.toJSONObject(), JSONObjectUtils.getJSONObject(metadata, EntityType.OPENID_RELYING_PARTY.getValue()));
                assertEquals(1, metadata.size());

                assertEquals(new LinkedList<>(crit), jwtClaimsSet.getStringListClaim("crit"));

                assertEquals(9, jwtClaimsSet.getClaims().size());


                // parse
                claims = new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);

                assertEquals(ISS, claims.getIssuer());
                assertEquals(SUB, claims.getSubject());
                assertEquals(IAT, claims.getIssueTime());
                assertEquals(EXP, claims.getExpirationTime());
                assertNull(claims.getJWKSet());
                assertEquals(new Audience(SUB).toSingleAudienceList(), claims.getAudience());
                assertEquals(TRUST_ANCHOR_ID, claims.getTrustAnchor());
                assertEquals(AUTHORITY_HINT, claims.getAuthorityHint());
                assertEquals(rpInfo.toJSONObject(), claims.getRPInformation().toJSONObject());
                assertNull(claims.getClientInformation());
                assertEquals(crit, claims.getCriticalExtensionClaims());
        }


        @Test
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


        @Test
        public void testValidate_invalidTrustAnchorID() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                // break trust_anchor_id
                claims.setClaim(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_CLAIM_NAME, null);

                try {
                        claims.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_anchor", e.getMessage());
                }

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_CLAIM_NAME, null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_anchor", e.getMessage());
                }
        }


        @Test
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


        @Test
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
                        assertEquals("Missing or invalid authority_hints", e.getMessage());
                }

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME,
                                Arrays.asList(AUTHORITY_HINT.getValue(), AUTHORITY_HINT.getValue()))
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid authority_hints", e.getMessage());
                }
        }


        @Test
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


        @Test
        public void testGetTrustAnchorID_parseException() {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                claims.setClaim(ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_CLAIM_NAME, new JSONObject()); // illegal

                assertNull(claims.getTrustAnchor());
        }


        @Test
        public void testGetRPInformation_parseException() {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JSONObject metadata = new JSONObject();
                metadata.put(EntityType.OPENID_RELYING_PARTY.getValue(), new JSONObject()); // illegal

                claims.setClaim(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME, metadata);

                assertNull(claims.getRPInformation());
        }


        @Test
        public void testGetClientInformation_parseException() {

                ClientInformation clientInfo = createClientInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, clientInfo
                );

                JSONObject metadata = new JSONObject();
                metadata.put(EntityType.OAUTH_CLIENT.getValue(), new JSONObject()); // illegal

                claims.setClaim(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME, metadata);

                assertNull(claims.getClientInformation());
        }


        @Test
        public void testValidate_missingIssuer() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .issuer((String) null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iss", e.getMessage());
                }
        }


        @Test
        public void testValidate_missingSubject() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .subject((String) null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
        }


        @Test
        public void testValidate_missingIssuedAtTime() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .issueTime((Date) null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
        }


        @Test
        public void testValidate_missingExpirationTime() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .expirationTime((Date) null)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid exp", e.getMessage());
                }
        }


        @Test
        public void testGetAuthorityHint_parseException() {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                claims.setClaim(ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME, new JSONObject()); // illegal

                assertNull(claims.getAuthorityHint());
        }


        @Test
        public void testGetJWKSet_parseException() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                claims.setClaim(ExplicitClientRegistrationClaimsSet.JWKS_CLAIM_NAME, "invalid"); // illegal

                assertNull(claims.getJWKSet());
        }


        @Test
        public void testValidate_audienceNotEqualToSubject() throws ParseException {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .audience("https://different.example.com")
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The aud does not match the sub", e.getMessage());
                }
        }


        @Test
        public void testWithNullJWKSet() throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );
                claims.setJWKSet(null);

                assertNull(claims.getJWKSet());

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                assertNull(jwtClaimsSet.getClaim("jwks"));

                assertEquals(8, jwtClaimsSet.getClaims().size());
        }


        @Test
        public void testValidate_metadataWithBothRPAndOAuthClient() throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);
                ClientInformation clientInfo = createClientInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                JSONObject metadata = new JSONObject();
                metadata.put(EntityType.OPENID_RELYING_PARTY.getValue(), rpInfo.toJSONObject());
                metadata.put(EntityType.OAUTH_CLIENT.getValue(), clientInfo.toJSONObject());

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME, metadata)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Both OpenID relying party and OAuth 2.0 client metadata present", e.getMessage());
                }
        }


        @Test
        public void testValidate_emptyMetadata() throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.METADATA_CLAIM_NAME, new JSONObject())
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing client registration metadata", e.getMessage());
                }
        }


        @Test
        public void testValidate_invalidCrit() throws Exception {

                OIDCClientInformation rpInfo = createRPInfo(SUB);

                ExplicitClientRegistrationClaimsSet claims = new ExplicitClientRegistrationClaimsSet(
                        ISS, SUB, IAT, EXP, TRUST_ANCHOR_ID, AUTHORITY_HINT, rpInfo
                );

                JWTClaimsSet jwtClaimsSet = claims.toJWTClaimsSet();

                jwtClaimsSet = new JWTClaimsSet.Builder(jwtClaimsSet)
                        .claim(ExplicitClientRegistrationClaimsSet.CRIT_CLAIM_NAME, 123)
                        .build();

                try {
                        new ExplicitClientRegistrationClaimsSet(jwtClaimsSet);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid crit", e.getMessage());
                }
        }
}
