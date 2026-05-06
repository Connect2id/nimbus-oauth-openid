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

package com.nimbusds.openid.federation.sdk.trust.marks;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkDelegationClaimsSet;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Date;


public class TrustMarkDelegationClaimsSetTest extends TestCase {


        private static final Issuer ISS = new Issuer("https://registry.example.com/companies");
        private static final Subject SUB = new Subject("https://tm-issuer.example.com");
        private static final Identifier ID = new Identifier("https://tm-issuer.example.com/registered-company");
        private static final Date IAT = DateUtils.fromSecondsSinceEpoch(1577833200L);
        private static final Date EXP = DateUtils.fromSecondsSinceEpoch(1609369200L);
        private static final URI REF = URI.create("https://tm-issuer.example.com/registered-company.pdf");


        public void testConstants() {

                assertEquals("id", TrustMarkDelegationClaimsSet.ID_CLAIM_NAME);
                assertEquals("exp", TrustMarkDelegationClaimsSet.EXP_CLAIM_NAME);
                assertEquals("ref", TrustMarkDelegationClaimsSet.REF_CLAIM_NAME);
        }


        public void testStandardClaimNames() {

                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("iss"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("sub"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("id"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("iat"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("exp"));
                assertTrue(TrustMarkDelegationClaimsSet.getStandardClaimNames().contains("ref"));
                assertEquals(6, TrustMarkDelegationClaimsSet.getStandardClaimNames().size());
        }


        public void testRequiredClaimNames() {

                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("iss"));
                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("sub"));
                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("id"));
                assertTrue(TrustMarkDelegationClaimsSet.getRequiredClaimNames().contains("iat"));
                assertEquals(4, TrustMarkDelegationClaimsSet.getRequiredClaimNames().size());
        }


        public void testParseExample() throws Exception {
                
                String json = 
                        "{" +
                        "  \"iss\": \"https://swamid.se\"," +
                        "  \"sub\": \"https://umu.se/op\"," +
                        "  \"iat\": 1577833200," +
                        "  \"exp\": 1609369200," +
                        "  \"id\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"" +
                        "}";

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new Issuer("https://swamid.se"), claimsSet.getIssuer());
                assertEquals(new Subject("https://umu.se/op"), claimsSet.getSubject());
                assertEquals(new Identifier("https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf"), claimsSet.getID());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1577833200), claimsSet.getIssueTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1609369200), claimsSet.getExpirationTime());

                assertEquals(JSONObjectUtils.parse(json), claimsSet.toJSONObject());
        }


        public void testFullySpecified() throws ParseException {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);

                assertEquals(ISS, claimsSet.getIssuer());
                assertEquals(SUB, claimsSet.getSubject());
                assertEquals(ID, claimsSet.getID());
                assertEquals(IAT, claimsSet.getIssueTime());

                assertNull(claimsSet.getExpirationTime());
                assertNull(claimsSet.getReference());

                claimsSet.setExpirationTime(EXP);
                assertEquals(EXP, claimsSet.getExpirationTime());

                claimsSet.setReference(REF);
                assertEquals(REF, claimsSet.getReference());

                JWTClaimsSet jwtClaimsSet = claimsSet.toJWTClaimsSet();

                assertEquals(claimsSet.toJSONObject(), new TrustMarkDelegationClaimsSet(jwtClaimsSet).toJSONObject());
        }


        public void testParse_missingRequiredClaims() throws Exception {

                String json =
                        "{" +
                        "  \"iss\": \"https://swamid.se\"," +
                        "  \"sub\": \"https://umu.se/op\"," +
                        "  \"iat\": 1577833200," +
                        "  \"id\": \"https://refeds.org/wp-content/uploads/2016/01/Sirtfi-1.0.pdf\"" +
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
                                assertEquals("Missing " + claimName, e.getMessage());
                        }
                }
        }


        public void testGetID_returnNullOnParseException() {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);

                // break iss, illegal type
                claimsSet.setClaim("id", 123);

                assertNull(claimsSet.getID());
        }


        public void testGetID_returnNullOnMissing() {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);

                // remove iss
                claimsSet.setClaim("id", null);

                assertFalse(claimsSet.toJSONObject().containsKey("id"));

                assertNull(claimsSet.getID());
        }


        public void testVerifier_INSTANCE() {

                assertEquals(
                        TrustMarkDelegationClaimsSet.getRequiredClaimNames(),
                        TrustMarkDelegationClaimsSet.Verifier.INSTANCE.getRequiredClaims()
                );

                assertTrue(TrustMarkDelegationClaimsSet.Verifier.INSTANCE.getProhibitedClaims().isEmpty());
        }


        public void testVerifier_INSTANCE_pass() throws Exception {

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, IAT);

                TrustMarkDelegationClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);
        }


        public void testVerifier_INSTANCE_expired() throws Exception {

                Date now = DateUtils.nowWithSecondsPrecision();
                Date oneDayAgo = new Date(now.getTime() - 24 * 3600 * 1000);
                Date oneHourAgo = new Date(now.getTime() - 3600 * 1000);

                Date iat = oneDayAgo;
                Date exp = oneHourAgo;

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, iat);

                TrustMarkDelegationClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);

                claimsSet.setExpirationTime(exp);

                try {
                        TrustMarkDelegationClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("Expired JWT", e.getMessage());
                }
        }


        public void testVerifier_INSTANCE_iatAheadOfNow() throws Exception {

                Date now = DateUtils.nowWithSecondsPrecision();
                Date oneHourAhead = new Date(now.getTime() + 3600 * 1000);

                Date iat = oneHourAhead;

                TrustMarkDelegationClaimsSet claimsSet = new TrustMarkDelegationClaimsSet(ISS, SUB, ID, iat);

                try {
                        TrustMarkDelegationClaimsSet.Verifier.INSTANCE.verify(claimsSet.toJWTClaimsSet(), null);
                        fail();
                } catch (BadJWTException e) {
                        assertEquals("JWT issue time must be before the current time", e.getMessage());
                }
        }
}
