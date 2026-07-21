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

package com.nimbusds.openid.federation.sdk.utils;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.openid.federation.sdk.FederationSettings;
import com.nimbusds.openid.federation.sdk.entities.EntityConfiguration;
import com.nimbusds.openid.federation.sdk.trust.TrustChainTest;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;


class JWTUtils_verifySignature_permittedJWSAlgsTest {


        @Test
        void verifySignaturePermittedAlg()
                throws Exception {

                EntityConfiguration ec = EntityConfiguration.sign(
                        TrustChainTest.createClaimsSetForOP(),
                        TrustChainTest.OP_RSA_JWK);

                Base64URL thumbprint = ec.verifySignature(
                        TrustChainTest.OP_JWK_SET,
                        FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);

                assertNotNull(thumbprint);
        }


        @Test
        void verifySignatureDisallowedAlg()
                throws Exception {

                EntityConfiguration ec = EntityConfiguration.sign(
                        TrustChainTest.createClaimsSetForOP(),
                        TrustChainTest.OP_RSA_JWK);

                try {
                        ec.verifySignature(
                                TrustChainTest.OP_JWK_SET,
                                Collections.singletonList(JWSAlgorithm.ES256));
                        fail();
                } catch (BadJOSEException e) {
                        assertTrue(e.getMessage().contains("JWS algorithm not permitted"));
                }
        }


        @Test
        void verifySignatureNullArgs()
                throws Exception {

                EntityConfiguration ec;
                try {
                        ec = EntityConfiguration.sign(
                                TrustChainTest.createClaimsSetForOP(),
                                TrustChainTest.OP_RSA_JWK);
                } catch (JOSEException e) {
                        throw new RuntimeException(e);
                }

                try {
                        ec.verifySignature(null, FederationSettings.DEFAULT_PERMITTED_JWS_ALGS);
                        fail();
                } catch (NullPointerException e) {
                        // expected
                }

                try {
                        ec.verifySignature(TrustChainTest.OP_JWK_SET, null);
                        fail();
                } catch (NullPointerException e) {
                        // expected
                }

                try {
                        JWTUtils.verifySignature(
                                ec.getSignedJWT(),
                                TrustChainTest.OP_JWK_SET,
                                null);
                        fail();
                } catch (NullPointerException e) {
                        // expected
                }
        }
}
