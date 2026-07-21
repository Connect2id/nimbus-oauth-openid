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
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.rp.ApplicationType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.Operator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.AdditionalOperators;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.GTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.additional.LTEOperator;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.*;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class MetadataPolicyTest {


        @Test
        void empty()
                throws Exception {

                MetadataPolicy metadataPolicy = new MetadataPolicy();

                assertNull(metadataPolicy.getMetadataParameterPolicy("no-such-parameter"));
                assertTrue(metadataPolicy.getMetadataParameterPolicies().isEmpty());

                assertFalse(metadataPolicy.containsAny(Collections.emptySet()));
                assertFalse(metadataPolicy.containsAny(Collections.singleton(new OperatorName("xxx"))));

                assertTrue(metadataPolicy.toJSONObject().isEmpty());
                assertEquals("{}", metadataPolicy.toJSONString());

                metadataPolicy = MetadataPolicy.parse("{}", null);

                assertTrue(metadataPolicy.getMetadataParameterPolicies().isEmpty());
        }


        @Test
        void withOneMetadataParameterPolicy()
                throws Exception {

                // Construct
                String nameIDTokenJWSAlg = "id_token_signing_alg";
                OneOfOperator oneOf = OneOfOperator.create(Arrays.asList("RS256", "RS384", "RS512"));
                MetadataParameterPolicy idTokenJWSAlgPolicy = new MetadataParameterPolicy(nameIDTokenJWSAlg, Collections.singletonList(oneOf));

                MetadataPolicy metadataPolicy = new MetadataPolicy(Collections.singleton(idTokenJWSAlgPolicy));

                // Getters
                assertEquals(idTokenJWSAlgPolicy, metadataPolicy.getMetadataParameterPolicy(nameIDTokenJWSAlg));

                assertTrue(metadataPolicy.getMetadataParameterPolicies().contains(idTokenJWSAlgPolicy));
                assertEquals(1, metadataPolicy.getMetadataParameterPolicies().size());

                // Contains any check
                assertTrue(metadataPolicy.containsAny(Collections.singleton(OneOfOperator.NAME)));
                assertTrue(metadataPolicy.containsAny(new HashSet<>(StandardOperators.INSTANCE.processingOrder())));
                assertFalse(metadataPolicy.containsAny(Collections.singleton(ValueOperator.NAME)));
                assertFalse(metadataPolicy.containsAny(Collections.emptySet()));

                // Output to JSON
                String json = metadataPolicy.toJSONString();
                assertEquals("{\"id_token_signing_alg\":{\"one_of\":[\"RS256\",\"RS384\",\"RS512\"]}}", json);

                // Parse
                assertEquals(metadataPolicy.toJSONObject(), MetadataPolicy.parse(json, null).toJSONObject());
        }


        @Test
        void recreateExample()
                throws Exception {

                String expected =
                        "{" +
                                "  \"scopes\": {" +
                                "    \"subset_of\": [\"openid\",\"eduperson\",\"phone\"]," +
                                "    \"superset_of\": [\"openid\"]," +
                                "    \"default\": [\"openid\",\"eduperson\"]" +
                                "  }," +
                                "  \"id_token_signed_response_alg\": {" +
                                "    \"one_of\": [\"ES256\",\"ES384\",\"ES512\"]" +
                                "  }," +
                                "  \"contacts\": {" +
                                "    \"add\": [\"helpdesk@federation.example.org\"]" +
                                "  }," +
                                "  \"application_type\": {" +
                                "    \"value\": \"web\"" +
                                "  }" +
                                "}";

                // Policy for the scope values
                SubsetOfOperator subsetOf = SubsetOfOperator.create(Arrays.asList("openid", "eduperson", "phone"));
                SupersetOfOperator supersetOf = SupersetOfOperator.create(Collections.singletonList("openid"));
                DefaultOperator defaultOp = DefaultOperator.create(Arrays.asList("openid", "eduperson"));

                MetadataParameterPolicy scopesPolicy = new MetadataParameterPolicy("scopes", Arrays.asList(subsetOf, supersetOf, defaultOp));

                // Policy for the ID token JWS algs
                OneOfOperator oneOf = OneOfOperator.create(Arrays.asList(JWSAlgorithm.ES256.getName(), JWSAlgorithm.ES384.getName(), JWSAlgorithm.ES512.getName()));

                MetadataParameterPolicy idTokenJWSAlgPolicy = new MetadataParameterPolicy("id_token_signed_response_alg", oneOf);

                // Policy for the contacts
                AddOperator addOp = AddOperator.create(Collections.singletonList("helpdesk@federation.example.org"));

                MetadataParameterPolicy contactsPolicy = new MetadataParameterPolicy("contacts", addOp);

                // Policy for the application type
                ValueOperator valueOp = ValueOperator.create(ApplicationType.WEB.toString());

                MetadataParameterPolicy appTypePolicy = new MetadataParameterPolicy("application_type", valueOp);

                MetadataPolicy metadataPolicy = new MetadataPolicy(Arrays.asList(scopesPolicy, idTokenJWSAlgPolicy, contactsPolicy, appTypePolicy));

                // To print the metadata policy
                String json = metadataPolicy.toJSONString();
                assertEquals(JSONObjectUtils.parse(expected), JSONObjectUtils.parse(json));

                // To parse a metadata policy
                metadataPolicy = MetadataPolicy.parse(json, null);
                assertEquals(JSONObjectUtils.parse(expected), metadataPolicy.toJSONObject());
        }


        @Test
        void example()
                throws Exception {

                String json =
                        "{" +
                                "\"scopes\":{" +
                                "  \"subset_of\":[\"openid\",\"eduperson\",\"phone\"]," +
                                "  \"superset_of\":[\"openid\"]," +
                                "  \"default\":[\"openid\",\"eduperson\"]}," +
                                "\"id_token_signed_response_alg\":{" +
                                "  \"one_of\":[\"ES256\",\"ES384\",\"ES512\"]}," +
                                "\"contacts\":{" +
                                "  \"add\":[\"helpdesk@federation.example.org\"]}," +
                                "\"application_type\":{" +
                                "  \"value\":\"web\"}" +
                                "}";

                MetadataPolicy metadataPolicy = MetadataPolicy.parse(json, null);

                // scopes
                MetadataParameterPolicy en = metadataPolicy.getMetadataParameterPolicy("scopes");
                assertEquals("scopes", en.getMetadataParameterName());
                List<Operator> ops = en.getOperators();
                assertEquals(3, ops.size());

                for (Operator op: ops) {

                        if (op instanceof SubsetOfOperator) {

                                SubsetOfOperator subsetOf = (SubsetOfOperator)op;
                                assertEquals(Arrays.asList("openid", "eduperson", "phone"), subsetOf.getConfiguredJSONArray());

                        } else if (op instanceof SupersetOfOperator) {

                                SupersetOfOperator supersetOf = (SupersetOfOperator)op;
                                assertEquals(Collections.singletonList("openid"), supersetOf.getConfiguredJSONArray());

                        } else if (op instanceof DefaultOperator) {

                                DefaultOperator defaultOp = (DefaultOperator)op;
                                assertEquals(Arrays.asList("openid", "eduperson"), defaultOp.getConfiguredValue());

                        } else {
                                fail();
                        }
                }

                // id_token_signed_response_alg
                en = metadataPolicy.getMetadataParameterPolicy("id_token_signed_response_alg");
                assertEquals("id_token_signed_response_alg", en.getMetadataParameterName());
                ops = en.getOperators();

                OneOfOperator oneOf = (OneOfOperator)ops.get(0);
                assertEquals(Arrays.asList("ES256", "ES384", "ES512"), oneOf.getConfiguredJSONArray());

                assertEquals(1, ops.size());

                // contacts
                en = metadataPolicy.getMetadataParameterPolicy("contacts");
                assertEquals("contacts", en.getMetadataParameterName());
                ops = en.getOperators();

                AddOperator add = (AddOperator)ops.get(0);
                assertEquals(Collections.singletonList("helpdesk@federation.example.org"), add.getConfiguredJSONArray());

                assertEquals(1, ops.size());

                // application_type
                en = metadataPolicy.getMetadataParameterPolicy("application_type");
                assertEquals("application_type", en.getMetadataParameterName());
                ops = en.getOperators();

                ValueOperator value = (ValueOperator)ops.get(0);
                assertEquals("web", value.getConfiguredValue());

                assertEquals(1, ops.size());

                // Iterator test
                Iterator<MetadataParameterPolicy> it = metadataPolicy.getMetadataParameterPolicies().iterator();

                Set<String> paramNamesToIterate = new HashSet<>(Arrays.asList("scopes", "id_token_signed_response_alg", "contacts", "application_type"));
                while (it.hasNext()) {
                        MetadataParameterPolicy entry = it.next();
                        paramNamesToIterate.remove(entry.getMetadataParameterName());
                }
                assertTrue(paramNamesToIterate.isEmpty());

                // Back to JSON object
                assertEquals(JSONObjectUtils.parse(json), metadataPolicy.toJSONObject());
        }


        @Test
        void applyToCopyVerbatim()
                throws Exception {

                MetadataPolicy policy = new MetadataPolicy(Collections.emptySet());

                OIDCClientMetadata metadata = new OIDCClientMetadata();
                metadata.setRedirectionURI(URI.create("https://example.com/cb"));
                metadata.setContacts(Collections.singletonList("admin@example.com"));
                metadata.applyDefaults();

                assertEquals(metadata.toJSONObject(), policy.applyTo(metadata.toJSONObject()));
        }


        @Test
        void applyTo()
                throws Exception {

                DefaultOperator defaultOp = DefaultOperator.create(URI.create("https://example.com/policy.html").toString());
                MetadataParameterPolicy policyURIPolicy = new MetadataParameterPolicy("policy_uri", defaultOp);

                MetadataPolicy rpPolicy = new MetadataPolicy(Collections.singleton(policyURIPolicy));

                OIDCClientMetadata rpMetadata = new OIDCClientMetadata();
                rpMetadata.setRedirectionURI(URI.create("https://example.com/cb"));
                rpMetadata.setContacts(Collections.singletonList("admin@example.com"));
                rpMetadata.applyDefaults();

                rpMetadata.setPolicyURI(URI.create("https://example.com/policy.html"));
                JSONObject expectedOut = rpMetadata.toJSONObject();

                assertEquals(expectedOut, rpPolicy.applyTo(rpMetadata.toJSONObject()));
        }


        // https://openid.bitbucket.io/connect/openid-federation-1_0.html#section-6.1.8
        @Test
        void applyToExample()
                throws Exception {

                String federationRpPolicyJSON =
                        "{" +
                                "    \"id_token_signed_response_alg\": {" +
                                "      \"one_of\": [" +
                                "        \"ES256\"," +
                                "        \"ES384\"" +
                                "      ]," +
                                "      \"default\": \"ES256\"" +
                                "    }," +
                                "    \"response_types\": {" +
                                "      \"subset_of\": [" +
                                "        \"code\"," +
                                "        \"code id_token\"" +
                                "      ]" +
                                "    }" +
                                "}";

                String orgRpPolicyJSON =
                        "{" +
                                "      \"contacts\": {" +
                                "        \"add\": [" +
                                "          \"helpdesk@example.com\"" +
                                "        ]" +
                                "      }," +
                                "      \"logo_uri\": {" +
                                "        \"one_of\": [" +
                                "          \"https://example.com/logo_small.svg\"," +
                                "          \"https://example.com/logo_big.svg\"" +
                                "        ]," +
                                "        \"default\": \"https://example.com/logo_small.svg\"" +
                                "      }" +
                                "}";

                MetadataPolicy federationRpPolicy = MetadataPolicy.parse(federationRpPolicyJSON, null);
                assertEquals(JSONObjectUtils.parse(federationRpPolicyJSON), federationRpPolicy.toJSONObject());

                MetadataPolicy orgRpPolicy = MetadataPolicy.parse(orgRpPolicyJSON, null);
                assertEquals(JSONObjectUtils.parse(orgRpPolicyJSON), orgRpPolicy.toJSONObject());

                MetadataPolicy mergedPolicy = federationRpPolicy.mergeSubordinate(orgRpPolicy);

                String rpMetadataJSON =
                        "{" +
                                "    \"contacts\": [" +
                                "      \"rp_admins@cs.example.com\"" +
                                "    ]," +
                                "    \"redirect_uris\": [" +
                                "      \"https://cs.example.com/rp1\"" +
                                "    ]," +
                                "    \"response_types\": [" +
                                "      \"code\"" +
                                "    ]" +
                                "}";

                JSONObject rpMetadata = JSONObjectUtils.parse(rpMetadataJSON);

                String expectedResolvedRpMetadataJSON =
                        "{" +
                                "    \"contacts\": [" +
                                "      \"rp_admins@cs.example.com\"," +
                                "      \"helpdesk@example.com\"" +
                                "    ]," +
                                "    \"logo_uri\": \"https://example.com/logo_small.svg\"," +
                                "    \"id_token_signed_response_alg\": \"ES256\"," +
                                "    \"response_types\": [" +
                                "      \"code\"" +
                                "    ]," +
                                "    \"redirect_uris\": [" +
                                "      \"https://cs.example.com/rp1\"" +
                                "    ]" +
                                "}";

                JSONObject expectedResolvedRpMetadata = JSONObjectUtils.parse(expectedResolvedRpMetadataJSON);

                assertEquals(expectedResolvedRpMetadata, mergedPolicy.applyTo(rpMetadata));
        }


        @Test
        void combineIllegalCombination()
                throws Exception {

                String federationRpPolicyJSON =
                        "{" +
                                "  \"grant_types\": {" +
                                "    \"subset_of\": [\"code\", \"refresh_token\"]," +
                                "    \"default\": [\"code\"]" +
                                "  }" +
                                "}";

                String orgRpPolicyJSON =
                        "{" +
                                "  \"grant_types\": {" +
                                "    \"value\": [\"implicit\"]" +
                                "  }" +
                                "}";


                MetadataPolicy federationPolicy = MetadataPolicy.parse(federationRpPolicyJSON, null);
                MetadataPolicy orgPolicy = MetadataPolicy.parse(orgRpPolicyJSON, null);

                try {
                        federationPolicy.mergeSubordinate(orgPolicy);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Illegal subordinate grant_types policy: Illegal default / value operator combination", e.getMessage());
                }
        }


        @Test
        void combineIllegalMerge()
                throws Exception {

                String federationRpPolicyJSON =
                        "{" +
                                "  \"id_token_signed_response_alg\": {" +
                                "    \"one_of\": [\"RS256\", \"RS384\", \"RS512\"]" +
                                "  }" +
                                "}";

                String orgRpPolicyJSON =
                        "{" +
                                "  \"id_token_signed_response_alg\": {" +
                                "    \"one_of\": [\"ES256\", \"ES384\", \"ES512\"]" +
                                "  }" +
                                "}";


                MetadataPolicy federationPolicy = MetadataPolicy.parse(federationRpPolicyJSON, null);
                MetadataPolicy orgPolicy = MetadataPolicy.parse(orgRpPolicyJSON, null);

                try {
                        federationPolicy.mergeSubordinate(orgPolicy);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Illegal subordinate id_token_signed_response_alg policy: Subordinate one_of operator merge produces empty intersection", e.getMessage());
                }
        }


        // https://openid.net/specs/openid-federation-1_0.html#section-6.1.5
        @Test
        void combineExample()
                throws Exception {

                String federationPolicyJSON =
                        "{" +
                                "    \"grant_types\": {" +
                                "      \"subset_of\": [\"authorization_code\", \"implicit\", \"refresh_token\"]," +
                                "      \"superset_of\": [\"authorization_code\"]," +
                                "      \"default\": [\"authorization_code\", \"refresh_token\"]" +
                                "    }," +
                                "    \"token_endpoint_auth_method\": {" +
                                "      \"one_of\": [" +
                                "        \"client_secret_post\"," +
                                "        \"client_secret_basic\"" +
                                "      ]" +
                                "    }," +
                                "    \"contacts\": {" +
                                "      \"add\": [\"helpdesk@federation.example.org\"]" +
                                "    }" +
                                "}";

                String orgPolicyJSON =
                        "{" +
                                "    \"grant_types\": {" +
                                "      \"subset_of\": [\"authorization_code\", \"refresh_token\"]," +
                                "      \"default\": [\"authorization_code\", \"refresh_token\"]" +
                                "    }," +
                                "    \"token_endpoint_auth_method\": {" +
                                "      \"one_of\": [" +
                                "        \"client_secret_post\"," +
                                "        \"client_secret_basic\"" +
                                "      ]," +
                                "      \"default\": \"client_secret_basic\"" +
                                "    }," +
                                "    \"contacts\": {" +
                                "      \"add\": [\"helpdesk@org.example.org\"]" +
                                "    }" +
                                "}";

                String combinedPolicyJSON =
                        "{" +
                                "    \"grant_types\": {" +
                                "      \"subset_of\": [\"authorization_code\", \"refresh_token\"]," +
                                "      \"superset_of\": [\"authorization_code\"]," +
                                "      \"default\": [\"authorization_code\", \"refresh_token\"]" +
                                "    }," +
                                "    \"token_endpoint_auth_method\": {" +
                                "      \"one_of\": [" +
                                "        \"client_secret_post\"," +
                                "        \"client_secret_basic\"" +
                                "      ]," +
                                "      \"default\": \"client_secret_basic\"" +
                                "    }," +
                                "    \"contacts\": {" +
                                "      \"add\": [" +
                                "        \"helpdesk@federation.example.org\"," +
                                "        \"helpdesk@org.example.org\"" +
                                "      ]" +
                                "    }" +
                                "}";

                MetadataPolicy federationPolicy = MetadataPolicy.parse(federationPolicyJSON, null);

                MetadataPolicy orgPolicy = MetadataPolicy.parse(orgPolicyJSON, null);

                MetadataPolicy mergedPolicy = federationPolicy.mergeSubordinate(orgPolicy);

                assertEquals(JSONObjectUtils.parse(combinedPolicyJSON), mergedPolicy.toJSONObject());
        }


        @Test
        void parseInterOpExampleOP()
                throws Exception {

                String policySpec =
                        "{" +
                                "  \"token_endpoint_auth_signing_alg_values_supported\": {" +
                                "    \"default\": [" +
                                "      \"ES256\"" +
                                "    ]," +
                                "    \"subset_of\": [" +
                                "      \"ES256\"," +
                                "      \"ES384\"," +
                                "      \"ES512\"" +
                                "    ]" +
                                "  }," +
                                "  \"userinfo_signing_alg_values_supported\": {" +
                                "    \"default\": [" +
                                "      \"ES256\"" +
                                "    ]," +
                                "    \"subset_of\": [" +
                                "      \"ES256\"," +
                                "      \"ES384\"," +
                                "      \"ES512\"" +
                                "    ]" +
                                "  }," +
                                "  \"id_token_signing_alg_values_supported\": {" +
                                "    \"default\": [" +
                                "      \"ES256\"" +
                                "    ]," +
                                "    \"subset_of\": [" +
                                "      \"ES256\"," +
                                "      \"ES384\"," +
                                "      \"ES512\"" +
                                "    ]" +
                                "  }," +
                                "  \"token_endpoint_auth_methods_supported\": {" +
                                "    \"value\": [" +
                                "      \"private_key_jwt\"" +
                                "    ]" +
                                "  }," +
                                "  \"contacts\": {" +
                                "    \"add\": [\"operations@feide.no\"]" +
                                "  }" +
                                "}";

                MetadataPolicy policy = MetadataPolicy.parse(policySpec, null);

                MetadataParameterPolicy en;
                JSONObject expected;

                en = policy.getMetadataParameterPolicy("token_endpoint_auth_signing_alg_values_supported");
                expected = new JSONObject();
                expected.put("default", Collections.singletonList("ES256"));
                expected.put("subset_of", Arrays.asList("ES256", "ES384", "ES512"));
                assertEquals(expected, en.toJSONObject());

                en = policy.getMetadataParameterPolicy("userinfo_signing_alg_values_supported");
                expected = new JSONObject();
                expected.put("default", Collections.singletonList("ES256"));
                expected.put("subset_of", Arrays.asList("ES256", "ES384", "ES512"));
                assertEquals(expected, en.toJSONObject());

                en = policy.getMetadataParameterPolicy("id_token_signing_alg_values_supported");
                expected = new JSONObject();
                expected.put("default", Collections.singletonList("ES256"));
                expected.put("subset_of", Arrays.asList("ES256", "ES384", "ES512"));
                assertEquals(expected, en.toJSONObject());

                en = policy.getMetadataParameterPolicy("token_endpoint_auth_methods_supported");
                expected = new JSONObject();
                expected.put("value", Collections.singletonList("private_key_jwt"));
                assertEquals(expected, en.toJSONObject());

                en = policy.getMetadataParameterPolicy("contacts");
                expected = new JSONObject();
                expected.put("add", Collections.singletonList("operations@feide.no"));
                assertEquals(expected, en.toJSONObject());

                assertEquals(5, policy.getMetadataParameterPolicies().size());
        }


        @Test
        void parseInterOpExampleRP()
                throws Exception {

                String policySpec =
                        "{" +
                                "  \"token_endpoint_auth_signing_alg\": {" +
                                "    \"default\": \"ES256\"," +
                                "    \"one_of\": [" +
                                "      \"ES256\"," +
                                "      \"ES384\"," +
                                "      \"ES512\"" +
                                "    ]" +
                                "  }," +
                                "  \"request_object_signing_alg\": {" +
                                "    \"default\": \"ES256\"," +
                                "    \"one_of\": [" +
                                "      \"ES256\"," +
                                "      \"ES384\"," +
                                "      \"ES512\"" +
                                "    ]" +
                                "  }," +
                                "  \"userinfo_signed_response_alg\": {" +
                                "    \"default\": \"ES256\"," +
                                "    \"one_of\": [" +
                                "      \"ES256\"," +
                                "      \"ES384\"," +
                                "      \"ES512\"" +
                                "    ]" +
                                "  }," +
                                "  \"id_token_signed_response_alg\": {" +
                                "    \"default\": \"ES256\"," +
                                "    \"one_of\": [" +
                                "      \"ES256\"," +
                                "      \"ES384\"," +
                                "      \"ES512\"" +
                                "    ]" +
                                "  }" +
                                "}";

                MetadataPolicy policy = MetadataPolicy.parse(policySpec, null);

                MetadataParameterPolicy en;
                JSONObject expected;

                en = policy.getMetadataParameterPolicy("token_endpoint_auth_signing_alg");
                expected = new JSONObject();
                expected.put("default", "ES256");
                expected.put("one_of", Arrays.asList("ES256", "ES384", "ES512"));
                assertEquals(expected, en.toJSONObject());

                en = policy.getMetadataParameterPolicy("request_object_signing_alg");
                expected = new JSONObject();
                expected.put("default", "ES256");
                expected.put("one_of", Arrays.asList("ES256", "ES384", "ES512"));
                assertEquals(expected, en.toJSONObject());

                en = policy.getMetadataParameterPolicy("userinfo_signed_response_alg");
                expected = new JSONObject();
                expected.put("default", "ES256");
                expected.put("one_of", Arrays.asList("ES256", "ES384", "ES512"));
                assertEquals(expected, en.toJSONObject());

                en = policy.getMetadataParameterPolicy("id_token_signed_response_alg");
                expected = new JSONObject();
                expected.put("default", "ES256");
                expected.put("one_of", Arrays.asList("ES256", "ES384", "ES512"));
                assertEquals(expected, en.toJSONObject());

                assertEquals(4, policy.getMetadataParameterPolicies().size());
        }


        @Test
        void additionalOperatorsBasic()
                throws Exception {

                String taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 3600" +
                                "  }" +
                                "}";

                Set<OperatorName> crit = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));
                MetadataPolicy taPolicy = MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);

                String metadataJSON =
                        "{}";

                assertTrue(taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON)).isEmpty());

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";

                JSONObject result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(metadataJSON), result);

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3601" +
                                "}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed lte check", e.getMessage());
                }
        }


        @Test
        void additionalOperatorsUnconditionalCombinationWithEssential()
                throws Exception {

                String taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 3600," +
                                "    \"essential\": true" +
                                "  }" +
                                "}";

                Set<OperatorName> crit = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));
                MetadataPolicy taPolicy = MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);

                String metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";

                JSONObject result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(metadataJSON), result);

                metadataJSON =
                        "{}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed essential check", e.getMessage());
                }

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";

                result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(metadataJSON), result);

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3601" +
                                "}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed lte check", e.getMessage());
                }
        }


        @Test
        void additionalOperatorsCombinationWithDefault()
                throws Exception {

                String taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 3600," +
                                "    \"default\": 3600," +
                                "    \"essential\": true" +
                                "  }" +
                                "}";

                Set<OperatorName> crit = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));
                MetadataPolicy taPolicy = MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);

                String metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";

                JSONObject result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(metadataJSON), result);

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3601" +
                                "}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed lte check", e.getMessage());
                }

                metadataJSON =
                        "{}";
                String expectedMetadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";
                result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(expectedMetadataJSON), result);
        }


        @Test
        void additionalOperatorsCombinationBetweenThenAndWithDefault()
                throws Exception {

                String taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 3600," +
                                "    \"gte\": 600," +
                                "    \"default\": 3600," +
                                "    \"essential\": true" +
                                "  }" +
                                "}";

                Set<OperatorName> crit = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));
                MetadataPolicy taPolicy = MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);

                String metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";

                JSONObject result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(metadataJSON), result);

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3601" +
                                "}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed lte check", e.getMessage());
                }

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 599" +
                                "}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed gte check", e.getMessage());
                }

                metadataJSON =
                        "{}";
                String expectedMetadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";
                result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(expectedMetadataJSON), result);
        }


        @Test
        void additionalOperatorsGteCombinationWithOneOf()
                throws Exception {

                String taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"gte\": 600," +
                                "    \"default\": 3600," +
                                "    \"one_of\": [600, 1800, 3600]" +
                                "  }" +
                                "}";

                Set<OperatorName> crit = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));
                MetadataPolicy taPolicy = MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);

                String metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";

                JSONObject result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(metadataJSON), result);

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3000" +
                                "}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed one_of check", e.getMessage());
                }


                taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"gte\": 600," +
                                "    \"one_of\": [599]" +
                                "  }" +
                                "}";

                try {
                        MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Illegal gte / one_of operator combination: The one_of values must be greater than or equal to the gte value", e.getMessage());
                }
        }


        @Test
        void additionalOperatorsLteCombinationWithOneOf()
                throws Exception {

                String taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 3600," +
                                "    \"default\": 3600," +
                                "    \"one_of\": [600, 1800, 3600]" +
                                "  }" +
                                "}";

                Set<OperatorName> crit = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));
                MetadataPolicy taPolicy = MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);

                String metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3600" +
                                "}";

                JSONObject result = taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                assertEquals(JSONObjectUtils.parse(metadataJSON), result);

                metadataJSON =
                        "{" +
                                "  \"default_max_age\": 3000" +
                                "}";

                try {
                        taPolicy.applyTo(JSONObjectUtils.parse(metadataJSON));
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed one_of check", e.getMessage());
                }


                taPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 3600," +
                                "    \"one_of\": [3601]" +
                                "  }" +
                                "}";

                try {
                        MetadataPolicy.parse(taPolicyJSON, crit, AdditionalOperators.INSTANCE);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Illegal lte / one_of operator combination: The one_of values must be less than or equal to the lte value", e.getMessage());
                }
        }


        @Test
        void mergeSubordinatePreservesCustomOperatorSchema()
                throws Exception {

                String federationPolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 3600" +
                                "  }" +
                                "}";

                String subordinatePolicyJSON =
                        "{" +
                                "  \"default_max_age\": {" +
                                "    \"lte\": 1800" +
                                "  }" +
                                "}";

                Set<OperatorName> crit = new LinkedHashSet<>(Arrays.asList(GTEOperator.NAME, LTEOperator.NAME));

                MetadataPolicy federationPolicy = MetadataPolicy.parse(
                        federationPolicyJSON,
                        crit,
                        AdditionalOperators.INSTANCE);

                MetadataPolicy subordinatePolicy = MetadataPolicy.parse(
                        subordinatePolicyJSON,
                        crit,
                        AdditionalOperators.INSTANCE);

                MetadataPolicy mergedPolicy = federationPolicy.mergeSubordinate(subordinatePolicy);

                MetadataParameterPolicy mergedParameterPolicy =
                        mergedPolicy.getMetadataParameterPolicy("default_max_age");

                assertEquals(AdditionalOperators.INSTANCE, mergedParameterPolicy.getOperatorSchema());

                JSONObject metadata = new JSONObject();
                metadata.put("default_max_age", 1800);
                assertEquals(metadata, mergedPolicy.applyTo(metadata));

                metadata.put("default_max_age", 1801);
                try {
                        mergedPolicy.applyTo(metadata);
                        fail();
                } catch (PolicyViolationException e) {
                        assertEquals("Invalid default_max_age: Failed lte check", e.getMessage());
                }
        }


        @Test
        void containsAnyNPE() {

                try {
                        new MetadataPolicy().containsAny(null);
                        fail();
                } catch (NullPointerException e) {
                        assertNotNull(e.getMessage());
                }
        }
}
