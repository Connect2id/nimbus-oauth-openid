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

package com.nimbusds.openid.connect.sdk.federation.entities;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.client.ClientMetadata;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.constraints.TrustChainConstraints;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.MetadataParameterPolicy;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.OneOfOperator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.SubsetOfOperator;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;

public class EntityStatementClaimsSet_ExamplesTest extends TestCase {


        public void testFigure2() throws Exception {

                String json =
                        "{" +
                        "  \"iss\": \"https://feide.no\"," +
                        "  \"sub\": \"https://ntnu.no\"," +
                        "  \"iat\": 1516239022," +
                        "  \"exp\": 1516298022," +
                        "  \"jwks\": {" +
                        "    \"keys\": [" +
                        "      {" +
                        "        \"kty\": \"RSA\"," +
                        "        \"alg\": \"RS256\"," +
                        "        \"use\": \"sig\"," +
                        "        \"key_ops\": [\"verify\"]," +
                        "        \"kid\": \"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs\"," +
                        "        \"n\": \"pnXBOusEANuug6ewezb9J_...\"," +
                        "        \"e\": \"AQAB\"" +
                        "      }" +
                        "    ]" +
                        "  }," +
                        "  \"metadata\": {" +
                        "    \"openid_provider\": {" +
                        "      \"issuer\": \"https://ntnu.no\"," +
                        "      \"organization_name\": \"NTNU\"" +
                        "    }," +
                        "    \"oauth_client\": {" +
                        "      \"organization_name\": \"NTNU\"" +
                        "    }" +
                        "  }," +
                        "  \"metadata_policy\": {" +
                        "    \"openid_provider\": {" +
                        "      \"id_token_signing_alg_values_supported\":" +
                        "        {\"subset_of\": [\"RS256\", \"RS384\", \"RS512\"]}," +
                        "      \"op_policy_uri\": {" +
                        "        \"regexp\":" +
                        "          \"^https:\\/\\/[\\\\w-]+\\\\.example\\\\.com\\/[\\\\w-]+\\\\.html\"}" +
                        "    }," +
                        "    \"oauth_client\": {" +
                        "      \"grant_types\": {" +
                        "        \"one_of\": [\"authorization_code\", \"client_credentials\"]" +
                        "      }" +
                        "    }" +
                        "  }," +
                        "  \"constraints\": {" +
                        "    \"max_path_length\": 2" +
                        "  }," +
                        "  \"crit\": [\"jti\"]," +
                        "  \"metadata_policy_crit\": [\"regexp\"]," +
                        "  \"source_endpoint\": \"https://feide.no/federation_api/fetch\"," +
                        "  \"jti\": \"7l2lncFdY6SlhNia\"" +
                        "}";

                EntityStatementClaimsSet claimsSet = new EntityStatementClaimsSet(JWTClaimsSet.parse(json));

                assertEquals(new Issuer("https://feide.no"), claimsSet.getIssuer());
                assertEquals(new Subject("https://ntnu.no"), claimsSet.getSubject());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1516239022L), claimsSet.getIssueTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1516298022), claimsSet.getExpirationTime());
                assertTrue(claimsSet.getExpirationTime().after(claimsSet.getIssueTime()));

                JWKSet jwkSet = claimsSet.getJWKSet();
                assertFalse(jwkSet.containsNonPublicKeys());
                RSAKey rsaKey = jwkSet.getKeys().get(0).toRSAKey();
                assertEquals(JWSAlgorithm.RS256, rsaKey.getAlgorithm());
                assertEquals(KeyUse.SIGNATURE, rsaKey.getKeyUse());
                assertEquals(Collections.singleton(KeyOperation.VERIFY), rsaKey.getKeyOperations());
                assertEquals("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", rsaKey.getKeyID());
                assertEquals(1, jwkSet.size());

                assertNull("Partial metadata", claimsSet.getOPMetadata());

                JSONObject opMetadata = claimsSet.getMetadata(EntityType.OPENID_PROVIDER);
                assertEquals("https://ntnu.no", opMetadata.get("issuer"));
                assertEquals("NTNU", opMetadata.get("organization_name"));
                assertEquals(2, opMetadata.size());

                ClientMetadata oAuthClientMetadata = claimsSet.getOAuthClientMetadata();
                assertEquals("NTNU", oAuthClientMetadata.getOrganizationName());
                assertEquals(1, oAuthClientMetadata.toJSONObject().size());

                assertEquals(2, claimsSet.getJSONObjectClaim("metadata").size());

                try {
                        claimsSet.getMetadataPolicy(EntityType.OPENID_PROVIDER);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Unsupported critical policy operator: regexp", e.getMessage());
                }

                // Get as JSON object
                JSONObject metadataPolicyJSONObject = claimsSet.getMetadataPolicyJSONObject();
                JSONObject opPolicyJSONObject = JSONObjectUtils.getJSONObject(metadataPolicyJSONObject, EntityType.OPENID_PROVIDER.getValue());
                MetadataParameterPolicy idTokenJWSAlgPolicy = MetadataParameterPolicy.parse(
                        "id_token_signing_alg_values_supported",
                        JSONObjectUtils.getJSONObject(opPolicyJSONObject, "id_token_signing_alg_values_supported"),
                        null
                );
                SubsetOfOperator subsetOf = (SubsetOfOperator) idTokenJWSAlgPolicy.getOperators().get(0);
                assertEquals(Arrays.asList("RS256", "RS384", "RS512"), subsetOf.getConfiguredJSONArray());
                assertEquals(1, idTokenJWSAlgPolicy.getOperators().size());

                MetadataPolicy oauthClientPolicy = claimsSet.getMetadataPolicy(EntityType.OAUTH_CLIENT);
                MetadataParameterPolicy grantTypesPolicy = oauthClientPolicy.getMetadataParameterPolicy("grant_types");
                OneOfOperator oneOf = (OneOfOperator) grantTypesPolicy.getOperators().get(0);
                assertEquals(Arrays.asList("authorization_code", "client_credentials"), oneOf.getConfiguredJSONArray());
                assertEquals(1, grantTypesPolicy.getOperators().size());

                TrustChainConstraints constraints = claimsSet.getConstraints();
                assertEquals(2, constraints.getMaxPathLength());
                assertTrue(constraints.getExcludedEntityIDs().isEmpty());
                assertTrue(constraints.getPermittedEntityIDs().isEmpty());
                assertTrue(constraints.getEntityTypeConstraint().allowsAny());

                assertEquals(Collections.singleton("jti"), claimsSet.getCriticalExtensionClaims());

                assertEquals(URI.create("https://feide.no/federation_api/fetch"), claimsSet.getSourceEndpointURI());

                assertEquals("7l2lncFdY6SlhNia", claimsSet.getStringClaim("jti"));
        }
}
