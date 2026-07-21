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

package com.nimbusds.openid.federation.sdk.policy.metadata;


import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.oauth2.sdk.GrantType;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.*;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;


class MetadataPolicy_ExamplesTest {


        @Test
        void exampleRP()
                throws Exception {

                String taPolicyJSON =
                        "{" +
                                "    \"grant_types\": {" +
                                "       \"default\": [" +
                                "        \"authorization_code\"" +
                                "      ]," +
                                "      \"subset_of\": [" +
                                "        \"authorization_code\"," +
                                "        \"refresh_token\"" +
                                "      ]," +
                                "      \"superset_of\": [" +
                                "        \"authorization_code\"" +
                                "      ]" +
                                "    }," +
                                "    \"token_endpoint_auth_method\": {" +
                                "      \"one_of\": [" +
                                "        \"private_key_jwt\"," +
                                "        \"self_signed_tls_client_auth\"" +
                                "      ]," +
                                "      \"essential\": true" +
                                "    }," +
                                "    \"token_endpoint_auth_signing_alg\" : {" +
                                "      \"one_of\": [" +
                                "        \"PS256\"," +
                                "        \"ES256\"" +
                                "      ]" +
                                "    }," +
                                "    \"subject_type\": {" +
                                "      \"value\": \"pairwise\"" +
                                "    }," +
                                "    \"contacts\": {" +
                                "      \"add\": [" +
                                "        \"helpdesk@federation.example.org\"" +
                                "      ]" +
                                "    }" +
                                "}";

                String intPolicyJSON =
                        "{" +
                                "      \"grant_types\": {" +
                                "        \"subset_of\": [" +
                                "          \"authorization_code\"" +
                                "        ]" +
                                "      }," +
                                "      \"token_endpoint_auth_method\": {" +
                                "        \"one_of\": [" +
                                "          \"self_signed_tls_client_auth\"" +
                                "        ]" +
                                "      }," +
                                "      \"contacts\": {" +
                                "        \"add\": [" +
                                "          \"helpdesk@org.example.org\"" +
                                "        ]" +
                                "      }" +
                                "}";

                String intAssertedMetadataJSON =
                        "{" +
                                "      \"sector_identifier_uri\": \"https://org.example.org/sector-ids.json\"," +
                                "      \"policy_uri\": \"https://org.example.org/policy.html\"" +
                                "}";

                MetadataPolicy taPolicy = MetadataPolicy.parse(
                        taPolicyJSON,
                        null
                );

                MetadataPolicy intPolicy = MetadataPolicy.parse(
                        intPolicyJSON,
                        null
                );

                MetadataPolicy mergedPolicy = taPolicy.mergeSubordinate(intPolicy);

                MetadataParameterPolicy grantTypesPolicy = mergedPolicy.getMetadataParameterPolicy("grant_types");
                MetadataParameterPolicy tokenEndpointAuthMethodPolicy = mergedPolicy.getMetadataParameterPolicy("token_endpoint_auth_method");
                MetadataParameterPolicy tokenEndpointAuthJWSAlgPolicy = mergedPolicy.getMetadataParameterPolicy("token_endpoint_auth_signing_alg");
                MetadataParameterPolicy subjectTypePolicy = mergedPolicy.getMetadataParameterPolicy("subject_type");
                MetadataParameterPolicy contactsPolicy = mergedPolicy.getMetadataParameterPolicy("contacts");
                assertEquals(5, mergedPolicy.getMetadataParameterPolicies().size());

                DefaultOperator defaultOp = (DefaultOperator)grantTypesPolicy.getOperatorsMap().get(DefaultOperator.NAME);
                assertEquals(Collections.singletonList(GrantType.AUTHORIZATION_CODE.getValue()), defaultOp.getConfiguredValue());
                SubsetOfOperator subsetOf = (SubsetOfOperator)grantTypesPolicy.getOperatorsMap().get(SubsetOfOperator.NAME);
                assertEquals(Collections.singletonList(GrantType.AUTHORIZATION_CODE.getValue()), subsetOf.getConfiguredJSONArray());
                SupersetOfOperator supersetOf = (SupersetOfOperator)grantTypesPolicy.getOperatorsMap().get(SupersetOfOperator.NAME);
                assertEquals(Collections.singletonList(GrantType.AUTHORIZATION_CODE.getValue()), supersetOf.getConfiguredJSONArray());
                assertEquals(3, grantTypesPolicy.getOperators().size());

                OneOfOperator oneOf = (OneOfOperator)tokenEndpointAuthMethodPolicy.getOperatorsMap().get(OneOfOperator.NAME);
                assertEquals(Collections.singletonList(ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH.getValue()), oneOf.getConfiguredJSONArray());
                EssentialOperator essential = (EssentialOperator)tokenEndpointAuthMethodPolicy.getOperatorsMap().get(EssentialOperator.NAME);
                assertTrue(essential.getConfiguredBoolean());
                assertEquals(2, tokenEndpointAuthMethodPolicy.getOperators().size());

                oneOf = (OneOfOperator)tokenEndpointAuthJWSAlgPolicy.getOperatorsMap().get(OneOfOperator.NAME);
                assertEquals(Arrays.asList(JWSAlgorithm.PS256.getName(), JWSAlgorithm.ES256.getName()), oneOf.getConfiguredJSONArray());
                assertEquals(1, tokenEndpointAuthJWSAlgPolicy.getOperators().size());

                ValueOperator value = (ValueOperator)subjectTypePolicy.getOperatorsMap().get(ValueOperator.NAME);
                assertEquals(SubjectType.PAIRWISE.toString(), value.getConfiguredValue());

                AddOperator add = (AddOperator)contactsPolicy.getOperatorsMap().get(AddOperator.NAME);
                assertEquals(Arrays.asList("helpdesk@federation.example.org", "helpdesk@org.example.org"), add.getConfiguredJSONArray());

                String rpMetadataJSON =
                        "{" +
                                "    \"redirect_uris\": [" +
                                "      \"https://rp.example.org/callback\"" +
                                "    ]," +
                                "    \"response_types\": [" +
                                "      \"code\"" +
                                "    ]," +
                                "    \"token_endpoint_auth_method\": \"self_signed_tls_client_auth\"," +
                                "    \"contacts\": [" +
                                "      \"rp_admins@rp.example.org\"" +
                                "    ]" +
                                "}";

                // apply INT metadata values

                JSONObject intAssertedMetadataJSONObject = JSONObjectUtils.parse(intAssertedMetadataJSON);
                JSONObject rpMetadataJSONObject = JSONObjectUtils.parse(rpMetadataJSON);

                JSONObject mergedRpMetadata = new JSONObject();
                mergedRpMetadata.putAll(rpMetadataJSONObject);
                mergedRpMetadata.putAll(intAssertedMetadataJSONObject);

                JSONObject finalRpMetadata = mergedPolicy.applyTo(mergedRpMetadata);

                String expectedResolvedRpMetadataJSON =
                        "{" +
                                "  \"redirect_uris\": [" +
                                "    \"https://rp.example.org/callback\"" +
                                "  ]," +
                                "  \"grant_types\": [" +
                                "    \"authorization_code\"" +
                                "  ]," +
                                "  \"response_types\": [" +
                                "    \"code\"" +
                                "  ]," +
                                "  \"token_endpoint_auth_method\": \"self_signed_tls_client_auth\"," +
                                "  \"subject_type\": \"pairwise\"," +
                                "  \"sector_identifier_uri\": \"https://org.example.org/sector-ids.json\"," +
                                "  \"policy_uri\": \"https://org.example.org/policy.html\"," +
                                "  \"contacts\": [" +
                                "    \"rp_admins@rp.example.org\"," +
                                "    \"helpdesk@federation.example.org\"," +
                                "    \"helpdesk@org.example.org\"" +
                                "  ]" +
                                "}";

                assertEquals(
                        JSONObjectUtils.parse(expectedResolvedRpMetadataJSON),
                        finalRpMetadata
                );

                OIDCClientMetadata rpMetadata = OIDCClientMetadata.parse(finalRpMetadata);
                assertEquals(Collections.singleton(URI.create("https://rp.example.org/callback")), rpMetadata.getRedirectionURIs());
                assertEquals(Collections.singleton(GrantType.AUTHORIZATION_CODE), rpMetadata.getGrantTypes());
                assertEquals(Collections.singleton(ResponseType.CODE), rpMetadata.getResponseTypes());
                assertEquals(ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH, rpMetadata.getTokenEndpointAuthMethod());
                assertEquals(SubjectType.PAIRWISE, rpMetadata.getSubjectType());
                assertEquals(URI.create("https://org.example.org/sector-ids.json"), rpMetadata.getSectorIDURI());
                assertEquals(URI.create("https://org.example.org/policy.html"), rpMetadata.getPolicyURI());
                assertEquals(
                        Arrays.asList(
                                "rp_admins@rp.example.org",
                                "helpdesk@federation.example.org",
                                "helpdesk@org.example.org"
                        ),
                        rpMetadata.getContacts()
                );
        }
}
