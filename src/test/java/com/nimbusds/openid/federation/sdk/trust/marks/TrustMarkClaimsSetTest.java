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


import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;


class TrustMarkClaimsSetTest {


        private static final Issuer ISS = new Issuer("https://federation.com");


        private static final Subject SUB = new Subject("https://op.c2id.com");


        private static final TrustMarkType TRUST_MARK_TYPE = new TrustMarkType("https://federation.com/mark.jpg");


        private static final Date NOW = DateUtils.nowWithSecondsPrecision();


        private static final Date IAT = NOW;


        private static final URI LOGO_URI = URI.create("https://federation.com/mark.jpg");


        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(NOW) + 3600);


        private static final URI REF = URI.create("https://federation/ref/123");


        private static final TrustMarkDelegation DELEGATION;


        static {
                TrustMarkDelegationClaimsSet delegationClaimsSet = new TrustMarkDelegationClaimsSet(
                        new Issuer("https://acme.example.com/accreditations"),
                        SUB,
                        TRUST_MARK_TYPE,
                        IAT,
                        null);
                try {
                        DELEGATION = TrustMarkDelegation.sign(
                                delegationClaimsSet,
                                new RSAKeyGenerator(2048)
                                        .keyUse(KeyUse.SIGNATURE)
                                        .keyIDFromThumbprint(true)
                                        .generate());
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void constants() {

                assertEquals("iss", TrustMarkClaimsSet.ISS_CLAIM_NAME);
                assertEquals("sub", TrustMarkClaimsSet.SUB_CLAIM_NAME);
                assertEquals("trust_mark_type", TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME);
                assertEquals("iat", TrustMarkClaimsSet.IAT_CLAIM_NAME);
                assertEquals("logo_uri", TrustMarkClaimsSet.LOGO_URI_CLAIM_NAME);
                assertEquals("exp", TrustMarkClaimsSet.EXP_CLAIM_NAME);
                assertEquals("ref", TrustMarkClaimsSet.REF_CLAIM_NAME);
                assertEquals("delegation", TrustMarkClaimsSet.DELEGATION_CLAIM_NAME);
        }


        @Test
        void standardClaimNames() {

                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("iss"));
                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("sub"));
                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("trust_mark_type"));
                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("iat"));
                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("logo_uri"));
                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("exp"));
                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("ref"));
                assertTrue(TrustMarkClaimsSet.getStandardClaimNames().contains("delegation"));
                assertEquals(8, TrustMarkClaimsSet.getStandardClaimNames().size());
        }


        @Test
        void requiredClaimNames() {

                assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("iss"));
                assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("sub"));
                assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("trust_mark_type"));
                assertTrue(TrustMarkClaimsSet.getRequiredClaimNames().contains("iat"));
                assertEquals(4, TrustMarkClaimsSet.getRequiredClaimNames().size());
        }


        @Test
        void exampleSelfSignedCertificationMark()
                throws Exception {

                String json = "{" +
                        "\"iss\": \"https://example.com/op\"," +
                        "\"sub\": \"https://example.com/op\"," +
                        "\"iat\": 1579621160," +
                        "\"trust_mark_type\": \"https://openid.net/certification/op\"," +
                        "\"logo_uri\": \"https://openid.net/wordpress-content/uploads/2016/05/oid-l-certification-mark-l-cmyk-150dpi-90mm.jpg\"," +
                        "\"ref\": \"https://openid.net/wordpress-content/uploads/2015/09/RolandHedberg-pyoidc-0.7.7-Basic-26-Sept-2015.zip\"" +
                        "}";

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new Issuer("https://example.com/op"), claimsSet.getIssuer());
                assertEquals(new Subject("https://example.com/op"), claimsSet.getSubject());
                assertEquals(1579621160L, claimsSet.getIssueTime().getTime() / 1000L);
                assertEquals(new TrustMarkType("https://openid.net/certification/op"), claimsSet.getType());
                assertEquals(new URI("https://openid.net/wordpress-content/uploads/2016/05/oid-l-certification-mark-l-cmyk-150dpi-90mm.jpg"), claimsSet.getLogoURI());
                assertEquals(new URI("https://openid.net/wordpress-content/uploads/2015/09/RolandHedberg-pyoidc-0.7.7-Basic-26-Sept-2015.zip"), claimsSet.getReference());
                assertEquals(6, claimsSet.toJSONObject().size());
        }


        @Test
        void exampleCieTrustMark()
                throws Exception {

                String json = "{" +
                        "\"trust_mark_type\":\"https://federation.id/openid_relying_party/public/\"," +
                        "\"iss\": \"https://trust-anchor.gov.id\"," +
                        "\"sub\": \"https://rp.cie.id\"," +
                        "\"iat\": 1579621160," +
                        "\"organization_name\": \"Organization name\"," +
                        "\"policy_uri\": \"https://rp.cie.id/privacy_policy\"," +
                        "\"tos_uri\": \"https://rp.cie.id/info_policy\"," +
                        "\"service_documentation\": \"https://rp.cie.id/api/v1/get/services\"," +
                        "\"ref\": \"https://rp.cie.id/documentation/manuale_operativo.pdf\"" +
                        "}";

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new TrustMarkType("https://federation.id/openid_relying_party/public/"), claimsSet.getType());
                assertEquals(new Issuer("https://trust-anchor.gov.id"), claimsSet.getIssuer());
                assertEquals(new Subject("https://rp.cie.id"), claimsSet.getSubject());
                assertEquals(1579621160, claimsSet.getIssueTime().getTime() / 1000L);
                assertEquals("Organization name", claimsSet.getStringClaim("organization_name"));
                assertEquals(new URI("https://rp.cie.id/privacy_policy"), claimsSet.getURIClaim("policy_uri"));
                assertEquals(new URI("https://rp.cie.id/info_policy"), claimsSet.getURIClaim("tos_uri"));
                assertEquals(new URI("https://rp.cie.id/api/v1/get/services"), claimsSet.getURIClaim("service_documentation"));
                assertEquals(new URI("https://rp.cie.id/documentation/manuale_operativo.pdf"), claimsSet.getReference());
                assertEquals(9, claimsSet.toJSONObject().size());
        }


        @Test
        void exampleCieUnderAgeTrustMark()
                throws Exception {

                String json = "{" +
                        "\"trust_mark_type\":\"https://federation.id/openid_relying_party/private/under-age\"," +
                        "\"iss\": \"https://trust-anchor.gov.id\"," +
                        "\"sub\": \"https://rp.cie.id\"," +
                        "\"iat\": 1579621160," +
                        "\"organization_name\": \"Organization name\"," +
                        "\"policy_uri\": \"https://rp.cie.id/privacy_policy\"," +
                        "\"tos_uri\": \"https://rp.cie.id/info_policy\"" +
                        "}";

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new TrustMarkType("https://federation.id/openid_relying_party/private/under-age"), claimsSet.getType());
                assertEquals(new Issuer("https://trust-anchor.gov.id"), claimsSet.getIssuer());
                assertEquals(new Subject("https://rp.cie.id"), claimsSet.getSubject());
                assertEquals(1579621160, claimsSet.getIssueTime().getTime() / 1000L);
                assertEquals("Organization name", claimsSet.getStringClaim("organization_name"));
                assertEquals(new URI("https://rp.cie.id/privacy_policy"), claimsSet.getURIClaim("policy_uri"));
                assertEquals(new URI("https://rp.cie.id/info_policy"), claimsSet.getURIClaim("tos_uri"));
                assertEquals(7, claimsSet.toJSONObject().size());
        }


        @Test
        void example3rdPartyAccreditation()
                throws Exception {

                String json = "{" +
                        "\"iss\": \"https://swamid.sunet.se\"," +
                        "\"sub\": \"https://umu.se/op\"," +
                        "\"iat\": 1577833200," +
                        "\"exp\": 1609369200," +
                        "\"trust_mark_type\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"" +
                        "}";

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new Issuer("https://swamid.sunet.se"), claimsSet.getIssuer());
                assertEquals(new Subject("https://umu.se/op"), claimsSet.getSubject());
                assertEquals(1577833200L, claimsSet.getIssueTime().getTime() / 1000);
                assertEquals(1609369200, claimsSet.getExpirationTime().getTime() / 1000);
                assertEquals(new TrustMarkType("https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf"), claimsSet.getType());
                assertEquals(5, claimsSet.toJSONObject().size());
        }


        @Test
        void minimal()
                throws Exception {

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, null);

                assertEquals(ISS, claimsSet.getIssuer());
                assertEquals(SUB, claimsSet.getSubject());
                assertEquals(TRUST_MARK_TYPE, claimsSet.getType());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertNull(claimsSet.getLogoURI());
                assertNull(claimsSet.getExpirationTime());
                assertNull(claimsSet.getReference());
                assertNull(claimsSet.getDelegation());

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                assertEquals(TRUST_MARK_TYPE.getValue(), jwtClaimsSet.getStringClaim("trust_mark_type"));
                assertEquals(IAT, jwtClaimsSet.getIssueTime());

                assertEquals(4, jwtClaimsSet.getClaims().size());

                claimsSet = new TrustMarkClaimsSet(jwtClaimsSet);

                assertEquals(ISS, claimsSet.getIssuer());
                assertEquals(SUB, claimsSet.getSubject());
                assertEquals(TRUST_MARK_TYPE, claimsSet.getType());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertNull(claimsSet.getLogoURI());
                assertNull(claimsSet.getExpirationTime());
                assertNull(claimsSet.getReference());
                assertNull(claimsSet.getDelegation());
        }


        @Test
        void fullySpecified()
                throws Exception {

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);
                claimsSet.setLogoURI(LOGO_URI);
                claimsSet.setReference(REF);
                claimsSet.setDelegation(DELEGATION);

                assertEquals(ISS, claimsSet.getIssuer());
                assertEquals(SUB, claimsSet.getSubject());
                assertEquals(TRUST_MARK_TYPE, claimsSet.getType());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertEquals(LOGO_URI, claimsSet.getLogoURI());
                assertEquals(EXP, claimsSet.getExpirationTime());
                assertEquals(REF, claimsSet.getReference());
                assertEquals(DELEGATION.getSignedJWT().serialize(), claimsSet.getDelegation().getSignedJWT().serialize());

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                assertEquals(ISS.getValue(), jwtClaimsSet.getIssuer());
                assertEquals(SUB.getValue(), jwtClaimsSet.getSubject());
                assertEquals(TRUST_MARK_TYPE.getValue(), jwtClaimsSet.getStringClaim("trust_mark_type"));
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(LOGO_URI, jwtClaimsSet.getURIClaim("logo_uri"));
                assertEquals(EXP, jwtClaimsSet.getExpirationTime());
                assertEquals(REF, jwtClaimsSet.getURIClaim("ref"));

                assertEquals(8, jwtClaimsSet.getClaims().size());

                claimsSet = new TrustMarkClaimsSet(jwtClaimsSet);

                assertEquals(ISS, claimsSet.getIssuer());
                assertEquals(SUB, claimsSet.getSubject());
                assertEquals(TRUST_MARK_TYPE, claimsSet.getType());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertEquals(LOGO_URI, claimsSet.getLogoURI());
                assertEquals(EXP, claimsSet.getExpirationTime());
                assertEquals(REF, claimsSet.getReference());
                assertEquals(DELEGATION.getSignedJWT().serialize(), claimsSet.getDelegation().getSignedJWT().serialize());
        }


        @Test
        void parseMissingRequiredClaims()
                throws Exception {

                String json =
                        "{" +
                                "  \"iss\": \"https://swamid.se\"," +
                                "  \"sub\": \"https://umu.se/op\"," +
                                "  \"iat\": 1577833200," +
                                "  \"trust_mark_type\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"" +
                                "}";

                JSONObject jsonObject = JSONObjectUtils.parse(json);

                assertTrue(jsonObject.keySet().containsAll(TrustMarkClaimsSet.getRequiredClaimNames()));

                // good
                new TrustMarkClaimsSet(JWTClaimsSet.parse(json));

                for (String claimName: jsonObject.keySet()) {

                        JSONObject illegalJSONObject = new JSONObject(jsonObject);
                        illegalJSONObject.remove(claimName);

                        try {
                                new TrustMarkClaimsSet(JWTClaimsSet.parse(illegalJSONObject));
                                fail();
                        } catch (ParseException e) {
                                assertEquals("Missing or invalid " + claimName, e.getMessage());
                        }
                }
        }


        @Test
        void parseInvalidLogoURI()
                throws Exception {

                String json =
                        "{" +
                                "  \"iss\": \"https://swamid.se\"," +
                                "  \"sub\": \"https://umu.se/op\"," +
                                "  \"iat\": 1577833200," +
                                "  \"trust_mark_type\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"," +
                                "  \"logo_uri\": 123" +
                                "}";

                try {
                        new TrustMarkClaimsSet(JWTClaimsSet.parse(json));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid logo_uri", e.getMessage());
                }
        }


        @Test
        void parseInvalidDelegation()
                throws Exception {

                String json =
                        "{" +
                                "  \"iss\": \"https://swamid.se\"," +
                                "  \"sub\": \"https://umu.se/op\"," +
                                "  \"iat\": 1577833200," +
                                "  \"trust_mark_type\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"," +
                                "  \"delegation\": \"not-a-jwt\"" +
                                "}";

                try {
                        new TrustMarkClaimsSet(JWTClaimsSet.parse(json));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid delegation", e.getMessage());
                }
        }


        @Test
        void getTypeReturnNullOnParseException() {

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, null);

                // break iss, illegal type
                claimsSet.setClaim("iss", 123);

                assertNull(claimsSet.getIssuer());
        }


        @Test
        void getTypeReturnNullOnMissing() {

                TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, null);

                // remove iss
                claimsSet.setClaim("iss", null);

                assertFalse(claimsSet.toJSONObject().containsKey("iss"));

                assertNull(claimsSet.getIssuer());
        }
}
