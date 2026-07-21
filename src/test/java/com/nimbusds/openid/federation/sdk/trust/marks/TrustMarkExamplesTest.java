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


import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.assertEquals;


class TrustMarkExamplesTest {


        // https://openid.net/specs/openid-federation-1_0.html#section-8.4.2
        @Test
        void parseExampleFigures3637()
                throws Exception {

                String jwt =
                        "eyJ0eXAiOiJ0cnVzdC1tYXJrK2p3dCIsImFsZyI6IlJTMjU2Iiwia2" +
                                "lkIjoia29zR20yd3VaaDlER21OeEF0a3VPNDBwUGpwTDMtakNmMU4tcVBPLVllVSJ9." +
                                "eyJpc3MiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdCIsInN1YiI6Imh0dHBzOi8" +
                                "vcnAuZXhhbXBsZS5pdC9zcGlkIiwiaWF0IjoxNTc5NjIxMTYwLCJ0cnVzdF9tYX" +
                                "JrX3R5cGUiOiJodHRwczovL3d3dy5zcGlkLmdvdi5pdC9jZXJ0aWZpY2F0aW9uL" +
                                "3JwIiwibG9nb191cmkiOiJodHRwczovL3d3dy5hZ2lkLmdvdi5pdC90aGVtZXMv" +
                                "Y3VzdG9tL2FnaWQvbG9nby5zdmciLCJyZWYiOiJodHRwczovL2RvY3MuaXRhbGl" +
                                "hLml0L2RvY3Mvc3BpZC1jaWUtb2lkYy1kb2NzL2l0L3ZlcnNpb25lLWNvcnJlbn" +
                                "RlLyJ9." +
                                "L_pSh1InEiFAcs3E-1HBM7fNZYwF5ru3UGA_8yc80dGS3sszfA_sbj4AoW_zAJW" +
                                "QBdZpjxnHBBmybYXFrfZBcqxcedsrvUYrmbt1nPYxbUE54fRRoZK-sJmVqh1GzS" +
                                "an5nOmkxuAtMinU8k_-aWnPWj83sYe2AzT2mMgkXiz8zhda3jZm8hoxZ4jR6B0Y" +
                                "AvbMlq2pPWO5OWKdZhiFRMSprwh0GYluQkK0j1aLNMGXD3keMJd2zEoWX9D7w2f" +
                                "XShAA48W3cNhuXyBVnCoum1K4IWK3s_fx4nIkp6W-V4jCBOpxp7Yo8LZ30o_xpE" +
                                "OzGTIECGWVR86azOAlwVC8XSA";

                SignedJWT trustMark = SignedJWT.parse(jwt);

                assertEquals(JWSAlgorithm.RS256, trustMark.getHeader().getAlgorithm());
                assertEquals(new JOSEObjectType("trust-mark+jwt"), trustMark.getHeader().getType());
                assertEquals("kosGm2wuZh9DGmNxAtkuO40pPjpL3-jCf1N-qPO-YeU", trustMark.getHeader().getKeyID());
                assertEquals(3, trustMark.getHeader().toJSONObject().size());

                TrustMarkClaimsSet trustMarkClaimsSet = new TrustMarkClaimsSet(trustMark.getJWTClaimsSet());
                assertEquals(new Issuer("https://www.agid.gov.it"), trustMarkClaimsSet.getIssuer());
                assertEquals(new Subject("https://rp.example.it/spid"), trustMarkClaimsSet.getSubject());
                assertEquals(new TrustMarkType("https://www.spid.gov.it/certification/rp"), trustMarkClaimsSet.getType());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1579621160), trustMarkClaimsSet.getIssueTime());
                assertEquals(URI.create("https://docs.italia.it/docs/spid-cie-oidc-docs/it/versione-corrente/"), trustMarkClaimsSet.getReference());
                assertEquals(URI.create("https://www.agid.gov.it/themes/custom/agid/logo.svg"), trustMarkClaimsSet.getLogoURI());
                assertEquals(6, trustMarkClaimsSet.toJSONObject().size());
        }
}
