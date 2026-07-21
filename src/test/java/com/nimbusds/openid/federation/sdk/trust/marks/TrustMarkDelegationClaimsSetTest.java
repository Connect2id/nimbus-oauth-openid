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


class TrustMarkDelegationClaimsSetTest {


        private static final Issuer ISS = new Issuer("https://registry.example.com/companies");


        private static final Subject SUB = new Subject("https://tm-issuer.example.com");


        private static final TrustMarkType TRUST_MARK_TYPE = new TrustMarkType("https://tm-issuer.example.com/registered-company");


        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(1577833200L);


        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(1609369200L);


        private static final URI REF = URI.create("https://tm-issuer.example.com/registered-company.pdf");


        @Test
        void constants() {

                assertEquals("trust_mark_type", TrustMarkDelegationClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME);
                assertEquals("exp", TrustMarkDelegationClaimsSet.EXP_CLAIM_NAME);
                assertEquals("ref", TrustMarkDelegationClaimsSet.REF_CLAIM_NAME);
        }


        @Test
        void standardClaimNames() {

                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("iss"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("sub"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("trust_mark_type"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("iat"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("exp"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("ref"));
                assertEquals(6, TrustMarkDelegationClaimsSet.getStandardClaimNames().size());
        }


        @Test
        void requiredClaimNames() {

                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("iss"));
                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("sub"));
                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("trust_mark_type"));
                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("iat"));
                assertEquals(4, TrustMarkDelegationClaimsSet.getRequiredClaimNames().size());
        }


        @Test
        void parseExample()
                throws Exception {

                String json =
                        "{" +
                                "  \"iss\": \"https://swamid.se\"," +
                                "  \"sub\": \"https://umu.se/op\"," +
                                "  \"iat\": 1577833200," +
                                "  \"exp\": 1609369200," +
                                "  \"trust_mark_type\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"" +
                                "}";

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new Issuer("https://swamid.se"), claimsSet.getIssuer());
                assertEquals(new Subject("https://umu.se/op"), claimsSet.getSubject());
                assertEquals(new TrustMarkType("https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf"), claimsSet.getType());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1577833200), claimsSet.getIssueTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1609369200), claimsSet.getExpirationTime());

                assertEquals(JSONObjectUtils.parse(json), claimsSet.toJSONObject());
        }


        @Test
        void fullySpecified()
                throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);

                assertEquals(ISS, claimsSet.getIssuer());
                assertEquals(SUB, claimsSet.getSubject());
                assertEquals(TRUST_MARK_TYPE, claimsSet.getType());
                assertEquals(IAT, claimsSet.getIssueTime());
                assertEquals(EXP, claimsSet.getExpirationTime());
                assertNull(claimsSet.getReference());

                claimsSet.setReference(REF);
                assertEquals(REF, claimsSet.getReference());

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                assertEquals(claimsSet.toJSONObject(), new TrustMarkDelegationClaimsSet(jwtClaimsSet).toJSONObject());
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

                assertTrue(jsonObject.keySet().containsAll(TrustMarkDelegationClaimsSet.getRequiredClaimNames()));

                // good
                new TrustMarkDelegationClaimsSet(JWTClaimsSet.parse(json));

                for (String claimName: jsonObject.keySet()) {

                        JSONObject illegalJSONObject = new JSONObject(jsonObject);
                        illegalJSONObject.remove(claimName);

                        try {
                                new TrustMarkDelegationClaimsSet(JWTClaimsSet.parse(illegalJSONObject));
                                fail();
                        } catch (ParseException e) {
                                assertEquals("Missing or invalid " + claimName, e.getMessage());
                        }
                }
        }


        @Test
        void parseInvalidExp()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = new TrustMarkDelegationClaimsSet(
                        ISS, SUB, TRUST_MARK_TYPE, IAT, EXP).toJWTClaimsSet();

                JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder(jwtClaimsSet);
                builder.claim(TrustMarkDelegationClaimsSet.EXP_CLAIM_NAME, new JSONObject());

                try {
                        new TrustMarkDelegationClaimsSet(builder.build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid exp", e.getMessage());
                }
        }


        @Test
        void parseInvalidRef()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = new TrustMarkDelegationClaimsSet(
                        ISS, SUB, TRUST_MARK_TYPE, IAT, EXP).toJWTClaimsSet();

                JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder(jwtClaimsSet);
                builder.claim(TrustMarkDelegationClaimsSet.REF_CLAIM_NAME, 123);

                try {
                        new TrustMarkDelegationClaimsSet(builder.build());
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid ref", e.getMessage());
                }
        }


        @Test
        void getTypeReturnNullOnParseException() {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);

                // break trust_mark_type, illegal type
                claimsSet.setClaim("trust_mark_type", 123);

                assertNull(claimsSet.getType());
        }


        @Test
        void getTypeReturnNullOnMissing() {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, TRUST_MARK_TYPE, IAT, EXP);

                // remove iss
                claimsSet.setClaim("trust_mark_type", null);

                assertFalse(claimsSet.toJSONObject().containsKey("trust_mark_type"));

                assertNull(claimsSet.getType());
        }
}
