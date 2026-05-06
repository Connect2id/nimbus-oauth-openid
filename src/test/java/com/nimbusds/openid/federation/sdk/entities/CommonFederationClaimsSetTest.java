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

package com.nimbusds.openid.federation.sdk.entities;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.as.AuthorizationServerMetadata;
import com.nimbusds.oauth2.sdk.client.ClientMetadata;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.federation.sdk.entities.CommonFederationClaimsSet;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.entities.FederationEntityMetadata;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMark;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkEntry;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkID;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;


public class CommonFederationClaimsSetTest extends TestCase {


        private static class Implementation extends CommonFederationClaimsSet {

        }


        public void testConstants() {

                assertEquals("exp", CommonFederationClaimsSet.EXP_CLAIM_NAME);
                assertEquals("metadata", CommonFederationClaimsSet.METADATA_CLAIM_NAME);
                assertEquals("trust_marks", CommonFederationClaimsSet.TRUST_MARKS_CLAIM_NAME);
        }


        public void testNPEs() {

                Implementation implementation = new Implementation();

                try {
                        implementation.getIssuerEntityID();
                        fail();
                } catch (NullPointerException e) {
                        assertNotNull(e.getMessage());
                }

                try {
                        implementation.getSubjectEntityID();
                        fail();
                } catch (NullPointerException e) {
                        assertNotNull(e.getMessage());
                }
        }


        public void testGettersAndSetters() throws ParseException {

                Implementation implementation = new Implementation();

                // iss, sub, iat, exp
                Issuer iss = new Issuer("https://iss.example.com");
                Subject sub = new Subject("https://sub.example.com");
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 3_600_000);

                implementation.setIssuer(iss);
                implementation.setClaim("sub", sub.getValue());

                assertEquals(new EntityID(iss), implementation.getIssuerEntityID());
                assertEquals(new EntityID(sub), implementation.getSubjectEntityID());

                assertNull(implementation.getIssueTime());
                assertNull(implementation.getExpirationTime());

                implementation.setClaim("iat", DateUtils.toSecondsSinceEpoch(iat));
                implementation.setClaim("exp", DateUtils.toSecondsSinceEpoch(exp));

                assertEquals(iat, implementation.getIssueTime());
                assertEquals(exp, implementation.getExpirationTime());

                assertFalse(implementation.hasMetadata());

                // metadata

                // federation entity
                assertNull(implementation.getFederationEntityMetadata());
                assertNull(implementation.getMetadata(EntityType.FEDERATION_ENTITY));

                FederationEntityMetadata federationEntityMetadata = new FederationEntityMetadata();
                URI fetchEndpoint = URI.create("https://c2id.com/fed/fetch");
                federationEntityMetadata.setFederationFetchEndpointURI(fetchEndpoint);

                implementation.setFederationEntityMetadata(federationEntityMetadata);

                assertEquals(federationEntityMetadata.toJSONObject(), implementation.getFederationEntityMetadata().toJSONObject());
                assertEquals(federationEntityMetadata.toJSONObject(), implementation.getMetadata(EntityType.FEDERATION_ENTITY));

                assertTrue(implementation.hasMetadata());

                // RP
                assertNull(implementation.getRPMetadata());
                assertNull(implementation.getMetadata(EntityType.OPENID_RELYING_PARTY));

                OIDCClientMetadata rpMetadata = new OIDCClientMetadata();
                rpMetadata.setRedirectionURI(URI.create("https://example.com/cb"));
                rpMetadata.applyDefaults();

                implementation.setRPMetadata(rpMetadata);

                assertEquals(rpMetadata.toJSONObject(), implementation.getRPMetadata().toJSONObject());
                assertEquals(rpMetadata.toJSONObject(), implementation.getMetadata(EntityType.OPENID_RELYING_PARTY));

                // OP
                assertNull(implementation.getOPMetadata());
                assertNull(implementation.getMetadata(EntityType.OPENID_PROVIDER));

                OIDCProviderMetadata opMetadata = new OIDCProviderMetadata(
                        new Issuer("https://op.example.com"),
                        Collections.singletonList(SubjectType.PAIRWISE),
                        URI.create("https://op.example.com/jwks.json"));
                opMetadata.applyDefaults();

                implementation.setOPMetadata(opMetadata);

                assertEquals(opMetadata.toJSONObject(), implementation.getOPMetadata().toJSONObject());
                assertEquals(opMetadata.toJSONObject(), implementation.getMetadata(EntityType.OPENID_PROVIDER));

                // OAuth client
                assertNull(implementation.getOAuthClientMetadata());
                assertNull(implementation.getMetadata(EntityType.OAUTH_CLIENT));

                ClientMetadata clientMetadata = new ClientMetadata();
                clientMetadata.setRedirectionURI(URI.create("https://example.com/cb"));
                clientMetadata.applyDefaults();

                implementation.setOAuthClientMetadata(clientMetadata);

                assertEquals(clientMetadata.toJSONObject(), implementation.getOAuthClientMetadata().toJSONObject());
                assertEquals(clientMetadata.toJSONObject(), implementation.getMetadata(EntityType.OAUTH_CLIENT));

                // OAuth server
                assertNull(implementation.getASMetadata());
                assertNull(implementation.getMetadata(EntityType.OAUTH_AUTHORIZATION_SERVER));

                AuthorizationServerMetadata asMetadata = new AuthorizationServerMetadata(new Issuer("https://as.example.com"));
                asMetadata.applyDefaults();

                implementation.setASMetadata(asMetadata);

                assertEquals(asMetadata.toJSONObject(), implementation.getASMetadata().toJSONObject());
                assertEquals(asMetadata.toJSONObject(), implementation.getMetadata(EntityType.OAUTH_AUTHORIZATION_SERVER));

                // Custom metadata
                EntityType iot = new EntityType("iot");

                JSONObject iotMetadata = new JSONObject();
                iotMetadata.put("device_id", "e159f3bb-4249-4363-b403-0010ad0aafc9");

                assertNull(implementation.getMetadata(iot));

                implementation.setMetadata(iot, iotMetadata);

                assertEquals(iotMetadata, implementation.getMetadata(iot));

                // JSON object
                JSONObject jsonObject = implementation.toJSONObject();
                assertEquals(iss.getValue(), jsonObject.get("iss"));
                assertEquals(sub.getValue(), jsonObject.get("sub"));
                assertEquals(DateUtils.toSecondsSinceEpoch(iat), jsonObject.get("iat"));
                assertEquals(DateUtils.toSecondsSinceEpoch(exp), jsonObject.get("exp"));
                JSONObject metadata = JSONObjectUtils.getJSONObject(jsonObject, "metadata");
                assertEquals(5, jsonObject.size());

                assertEquals(federationEntityMetadata.toJSONObject(), metadata.get(EntityType.FEDERATION_ENTITY.getValue()));
                assertEquals(rpMetadata.toJSONObject(), metadata.get(EntityType.OPENID_RELYING_PARTY.getValue()));
                assertEquals(opMetadata.toJSONObject(), metadata.get(EntityType.OPENID_PROVIDER.getValue()));
                assertEquals(asMetadata.toJSONObject(), metadata.get(EntityType.OAUTH_AUTHORIZATION_SERVER.getValue()));
                assertEquals(clientMetadata.toJSONObject(), metadata.get(EntityType.OAUTH_CLIENT.getValue()));
                assertEquals(iotMetadata, metadata.get(iot.getValue()));

                assertEquals(6, metadata.size());

                // clear all metadata
                implementation.setFederationEntityMetadata(null);
                implementation.setRPMetadata(null);
                implementation.setOPMetadata(null);
                implementation.setASMetadata(null);
                implementation.setOAuthClientMetadata(null);
                implementation.setMetadata(iot, null);

                assertFalse(implementation.hasMetadata());

                jsonObject = implementation.toJSONObject();
                assertEquals(iss.getValue(), jsonObject.get("iss"));
                assertEquals(sub.getValue(), jsonObject.get("sub"));
                assertEquals(DateUtils.toSecondsSinceEpoch(iat), jsonObject.get("iat"));
                assertEquals(DateUtils.toSecondsSinceEpoch(exp), jsonObject.get("exp"));
                assertTrue(JSONObjectUtils.getJSONObject(jsonObject, "metadata").isEmpty());
                assertEquals(5, jsonObject.size());
        }


        public void testWithTrustMarks()
                throws Exception {

                Implementation implementation = new Implementation();

                // iss, sub, iat, exp
                Issuer iss = new Issuer("https://iss.example.com");
                Subject sub = new Subject("https://sub.example.com");
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 3_600_000);

                implementation.setIssuer(iss);
                implementation.setClaim("sub", sub.getValue());
                implementation.setClaim("iat", DateUtils.toSecondsSinceEpoch(iat));
                implementation.setClaim("exp", DateUtils.toSecondsSinceEpoch(exp));

                assertEquals(iss, implementation.getIssuer());
                assertEquals(sub, implementation.getSubject());
                assertEquals(iat, implementation.getIssueTime());
                assertEquals(exp, implementation.getExpirationTime());

                assertFalse(implementation.hasMetadata());

                assertNull(implementation.getTrustMarks());
                assertTrue(implementation.getTrustMarkIDs().isEmpty());

                TrustMarkClaimsSet tmClaims_1 = new TrustMarkClaimsSet(
                        new Issuer("https://tm-1.example.com"),
                        sub,
                        new TrustMarkID("tm-1"),
                        iat);

                TrustMarkClaimsSet tmClaims_2 = new TrustMarkClaimsSet(
                        new Issuer("https://tm-1.example.com"),
                        sub,
                        new TrustMarkID("tm-2"),
                        iat);

                TrustMark tm_1 = TrustMark.sign(tmClaims_1, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());
                TrustMark tm_2 = TrustMark.sign(tmClaims_2, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());

                assertNull(implementation.getTrustMarkByID(tmClaims_1.getID()));
                assertNull(implementation.getTrustMarkByID(tmClaims_2.getID()));

                List<TrustMarkEntry> trustMarkEntries = Arrays.asList(tm_1.toEntry(), tm_2.toEntry());

                implementation.setTrustMarks(trustMarkEntries);

                assertEquals(tm_1.getSignedJWT().serialize(), implementation.getTrustMarks().get(0).getTrustMark().getSignedJWT().serialize());
                assertEquals(tm_2.getSignedJWT().serialize(), implementation.getTrustMarks().get(1).getTrustMark().getSignedJWT().serialize());
                assertEquals(2, implementation.getTrustMarks().size());

                assertEquals(tm_1.getSignedJWT().serialize(), implementation.getTrustMarkByID(tm_1.getID()).getSignedJWT().serialize());
                assertEquals(tm_2.getSignedJWT().serialize(), implementation.getTrustMarkByID(tm_2.getID()).getSignedJWT().serialize());
                assertNull(implementation.getTrustMarkByID(new TrustMarkID("tm-3")));

                assertEquals(Arrays.asList(tm_1.getID(), tm_2.getID()), implementation.getTrustMarkIDs());
        }


        public void testGetTrustMarks_emptyArray() {

                Implementation implementation = new Implementation();

                implementation.setClaim("trust_marks", Collections.emptyList());

                assertTrue(implementation.getTrustMarks().isEmpty());
                assertTrue(implementation.getTrustMarkIDs().isEmpty());

                assertNull(implementation.getTrustMarkByID(new TrustMarkID("tm-1")));
        }


        public void testGetTrustMarks_arrayWithIllegalObjects() {

                Implementation implementation = new Implementation();

                implementation.setClaim("trust_marks", Arrays.asList(new JSONObject(), new JSONObject()));

                assertTrue(implementation.getTrustMarks().isEmpty());
                assertTrue(implementation.getTrustMarkIDs().isEmpty());

                assertNull(implementation.getTrustMarkByID(new TrustMarkID("tm-1")));
        }


        public void testGetTrustMarks_ignoreIllegalTrustMarkJSONObject()
                throws JOSEException {

                Implementation implementation = new Implementation();

                // iss, sub, iat, exp
                Issuer iss = new Issuer("https://iss.example.com");
                Subject sub = new Subject("https://sub.example.com");
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 3_600_000);

                implementation.setIssuer(iss);
                implementation.setClaim("sub", sub.getValue());
                implementation.setClaim("iat", DateUtils.toSecondsSinceEpoch(iat));
                implementation.setClaim("exp", DateUtils.toSecondsSinceEpoch(exp));

                TrustMarkClaimsSet tmClaims_1 = new TrustMarkClaimsSet(
                        new Issuer("https://tm-1.example.com"),
                        sub,
                        new TrustMarkID("tm-1"),
                        iat);

                TrustMark tm_1 = TrustMark.sign(tmClaims_1, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());

                implementation.setClaim("trust_marks", Arrays.asList(new JSONObject(), tm_1.toEntry().toJSONObject()));

                List<TrustMarkEntry> trustMarkEntries = implementation.getTrustMarks();
                assertEquals(tm_1.getSignedJWT().serialize(), trustMarkEntries.get(0).getTrustMark().getSignedJWT().serialize());
                assertEquals(1, trustMarkEntries.size());

                assertEquals(Collections.singletonList(tm_1.getID()), implementation.getTrustMarkIDs());

                assertEquals(tm_1.getSignedJWT().serialize(), implementation.getTrustMarkByID(new TrustMarkID("tm-1")).getSignedJWT().serialize());
                assertNull(implementation.getTrustMarkByID(new TrustMarkID("tm-2")));
        }


        public void testGetTrustMarks_ignoreTrustMarkJSONObjectWithIDMismatch()
                throws JOSEException {

                Implementation implementation = new Implementation();

                // iss, sub, iat, exp
                Issuer iss = new Issuer("https://iss.example.com");
                Subject sub = new Subject("https://sub.example.com");
                Date iat = DateUtils.nowWithSecondsPrecision();
                Date exp = new Date(iat.getTime() + 3_600_000);

                implementation.setIssuer(iss);
                implementation.setClaim("sub", sub.getValue());
                implementation.setClaim("iat", DateUtils.toSecondsSinceEpoch(iat));
                implementation.setClaim("exp", DateUtils.toSecondsSinceEpoch(exp));

                TrustMarkClaimsSet tmClaims_1 = new TrustMarkClaimsSet(
                        new Issuer("https://tm-1.example.com"),
                        sub,
                        new TrustMarkID("tm-1"),
                        iat);

                TrustMark tm_1 = TrustMark.sign(tmClaims_1, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());

                JSONObject entryJSONObject = new JSONObject();
                entryJSONObject.put("id", "xxx");
                entryJSONObject.put("trust_mark", tm_1.getSignedJWT().serialize());

                implementation.setClaim("trust_marks", Collections.singletonList(entryJSONObject));

                assertTrue(implementation.getTrustMarks().isEmpty());

                assertNull(implementation.getTrustMarkByID(new TrustMarkID("xxx")));

                assertEquals(Collections.singletonList(new TrustMarkID("xxx")), implementation.getTrustMarkIDs());
        }


        public void testGetTrustMarks_swallowParseException() {

                Implementation implementation = new Implementation();
                implementation.setClaim(Implementation.TRUST_MARKS_CLAIM_NAME, "xxx");
                assertNull(implementation.getTrustMarks());
        }


        public void testGetTrustMarkIDs_ignoreMissingTrustMarkJWT() {

                Implementation implementation = new Implementation();

                JSONObject tmEntry_1 = new JSONObject();
                tmEntry_1.put("id", "tm-1");
                JSONObject tmEntry_2 = new JSONObject();
                tmEntry_2.put("id", "tm-2");

                implementation.setClaim("trust_marks", Arrays.asList(tmEntry_1, tmEntry_2));

                assertEquals(Arrays.asList(new TrustMarkID("tm-1"), new TrustMarkID("tm-2")), implementation.getTrustMarkIDs());

                assertNull(implementation.getTrustMarkByID(new TrustMarkID("tm-1")));
                assertNull(implementation.getTrustMarkByID(new TrustMarkID("tm-2")));

                assertTrue(implementation.getTrustMarks().isEmpty());
        }


        public void testValidate() throws ParseException {

                Implementation implementation = new Implementation();

                // iss
                try {
                        implementation.validate();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iss", e.getMessage());
                }
                try {
                        implementation.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iss", e.getMessage());
                }

                implementation.setIssuer(new Issuer("https://iss.example.com"));

                // sub
                try {
                        implementation.validate();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
                try {
                        implementation.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }

                implementation.setSubject(new Subject("https://sub.example.com"));

                // iat
                try {
                        implementation.validate();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }
                try {
                        implementation.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid iat", e.getMessage());
                }

                implementation.setIssueTime(DateUtils.nowWithSecondsPrecision());

                // exp
                try {
                        implementation.validate();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid exp", e.getMessage());
                }
                try {
                        implementation.toJWTClaimsSet();
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid exp", e.getMessage());
                }

                implementation.setDateClaim(CommonFederationClaimsSet.EXP_CLAIM_NAME, DateUtils.nowWithSecondsPrecision());

                // pass
                implementation.validate();
                JWTClaimsSet jwtClaimsSet = implementation.toJWTClaimsSet();

                assertEquals(implementation.getIssuer().getValue(), jwtClaimsSet.getIssuer());
                assertEquals(implementation.getSubject().getValue(), jwtClaimsSet.getSubject());
                assertEquals(implementation.getIssueTime(), jwtClaimsSet.getIssueTime());
                assertEquals(implementation.getExpirationTime(), jwtClaimsSet.getExpirationTime());

                assertEquals(4, jwtClaimsSet.getClaims().size());
        }
}
