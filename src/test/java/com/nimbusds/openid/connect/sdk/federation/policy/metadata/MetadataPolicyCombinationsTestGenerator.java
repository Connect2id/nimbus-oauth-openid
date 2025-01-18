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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata;

import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.GenericConfigurable;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables.JSONArrayConfigurable;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.standard.*;
import com.thetransactioncompany.json.pretty.PrettyJson;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;
import org.apache.commons.io.FileUtils;
import org.apache.commons.math3.util.Combinations;
import org.junit.Ignore;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.*;


/**
 * Generates test vectors for metadata policy combination and enforcement.
 * TODO: Cover errors:
 * "The value must be a subset of the values of add"
 * "The value must be non-null when essential is true"
 * "The values of add must be a subset of the values of subset_of"
 */
public class MetadataPolicyCombinationsTestGenerator {


        private static final Set<OperatorName> ARRAY_PARAM = new HashSet<>(
                Arrays.asList(
                        ValueOperator.NAME,
                        DefaultOperator.NAME,
                        SubsetOfOperator.NAME,
                        SupersetOfOperator.NAME
                )
        );

        private static final Set<OperatorName> STRING_PARAM = new HashSet<>(
                Arrays.asList(
                        ValueOperator.NAME,
                        DefaultOperator.NAME,
                        OneOfOperator.NAME
                )
        );

        private static final Set<OperatorName> BOOLEAN_PARAM = new HashSet<>(
                Arrays.asList(
                        ValueOperator.NAME,
                        DefaultOperator.NAME
                )
        );

        private static MetadataPolicy parseMetadataPolicy(final JSONObject o) {
                try {
                        return MetadataPolicy.parse(o, Collections.<OperatorName>emptySet(), StandardOperators.INSTANCE);
                } catch (Exception e) {
                        throw new RuntimeException(e);
                }
        }

        private static MetadataPolicy composePolicy_stringMetadataParameter_stringConfig(final OperatorName operatorName, final boolean essential) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("id_token_signed_response_alg", paramPolicy);
                paramPolicy.put(operatorName.getValue(), "RS256");
                if (essential) {
                        paramPolicy.put("essential", true);
                }
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_stringMetadataParameter_jsonArrayConfig_2(final OperatorName operatorName, final boolean essential) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("id_token_signed_response_alg", paramPolicy);
                paramPolicy.put(operatorName.getValue(), Arrays.asList("RS256", "ES256"));
                if (essential) {
                        paramPolicy.put("essential", true);
                }
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_stringMetadataParameter(final Operator operator, final boolean essential) {
                if (operator instanceof JSONArrayConfigurable) {
                        return composePolicy_stringMetadataParameter_jsonArrayConfig_2(operator.getOperatorName(), essential);
                }
                else if (operator instanceof GenericConfigurable) {
                        return composePolicy_stringMetadataParameter_stringConfig(operator.getOperatorName(), essential);
                } else {
                        throw new RuntimeException();
                }
        }

        private static MetadataPolicy composeValueNullPolicy() {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("logo_uri", paramPolicy);
                paramPolicy.put(ValueOperator.NAME.getValue(), null);
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_stringNullableMetadataParameter_stringConfig(final OperatorName operatorName) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("logo_uri", paramPolicy);
                paramPolicy.put(operatorName.getValue(), "https://example.com/logo.png");
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_stringNullableMetadataParameter_jsonArrayConfig_2(final OperatorName operatorName) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("logo_uri", paramPolicy);
                paramPolicy.put(operatorName.getValue(), Arrays.asList("https://example.com/logo.png", "https://example.org/logo.png"));
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_stringNullableMetadataParameter(final Operator operator) {
                if (operator instanceof JSONArrayConfigurable) {
                        return composePolicy_stringNullableMetadataParameter_jsonArrayConfig_2(operator.getOperatorName());
                }
                else if (operator instanceof GenericConfigurable) {
                        return composePolicy_stringNullableMetadataParameter_stringConfig(operator.getOperatorName());
                } else {
                        throw new RuntimeException();
                }
        }

        private static MetadataPolicy composePolicy_jsonArrayMetadataParameter_0(final OperatorName operatorName, final boolean essential) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("grant_types", paramPolicy);
                paramPolicy.put(operatorName.getValue(), Collections.emptyList());
                if (essential) {
                        paramPolicy.put("essential", true);
                }
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_jsonArrayMetadataParameter_1(final OperatorName operatorName, final boolean essential) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("grant_types", paramPolicy);
                paramPolicy.put(operatorName.getValue(), Collections.singletonList("authorization_code"));
                if (essential) {
                        paramPolicy.put("essential", true);
                }
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_jsonArrayMetadataParameter_2(final OperatorName operatorName, final boolean essential) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("grant_types", paramPolicy);
                paramPolicy.put(operatorName.getValue(), Arrays.asList("authorization_code", "refresh_token"));
                if (essential) {
                        paramPolicy.put("essential", true);
                }
                return parseMetadataPolicy(policy);
        }

        private static MetadataPolicy composePolicy_jsonArrayMetadataParameter(final OperatorName operatorName, int numItems, final boolean essential) {
                switch (numItems) {
                        case 0: return composePolicy_jsonArrayMetadataParameter_0(operatorName, essential);
                        case 1: return composePolicy_jsonArrayMetadataParameter_1(operatorName, essential);
                        case 2: return composePolicy_jsonArrayMetadataParameter_2(operatorName, essential);
                        default: throw new RuntimeException();
                }
        }

        private static MetadataPolicy composePolicy_booleanMetadataParameter(final OperatorName operatorName, final boolean value) {
                JSONObject policy = new JSONObject();
                JSONObject paramPolicy = new JSONObject();
                policy.put("require_auth_time", paramPolicy);
                paramPolicy.put(operatorName.getValue(), value);
                return parseMetadataPolicy(policy);
        }

        static class Output {

                List<TestVector> testVectors = new LinkedList<>();

                public TestVector createTestVector(final int n) {
                        TestVector testVector = new TestVector(n);
                        testVectors.add(testVector);
                        return testVector;
                }

                public void write() {
                        JSONArray jsonArray = new JSONArray();
                        for (TestVector testVector : testVectors) {
                                jsonArray.add(testVector.toJSONObject());
                        }
                        String prettyJSON = new PrettyJson().format(jsonArray);
                        try {
                                FileUtils.write(new File("target/metadata-policy-test-vectors.json"), prettyJSON);
                        } catch (IOException e) {
                                throw new RuntimeException(e);
                        }
                }
        }

        static class TestVector {

                Map<String, Object> o = new LinkedHashMap<>();

                public TestVector(int n) {
                        o.put("n", n);
                }

                public void recordCombination(final OperatorName o1, final OperatorName o2, final boolean essential) {
                        List<String> combination = new LinkedList<>(Arrays.asList(o1.getValue(), o2.getValue()));
                        if (essential) {
                                combination.add(EssentialOperator.NAME.getValue());
                        }
                        o.put("combination", combination);
                }

                public void recordTrustAnchorPolicy(final MetadataPolicy metadataPolicy) {
                        o.put("TA", metadataPolicy.toJSONObject());
                }

                public void recordIntermediatePolicy(final MetadataPolicy metadataPolicy) {
                        o.put("INT", metadataPolicy.toJSONObject());
                }

                public void recordMergedPolicy(final MetadataPolicy metadataPolicy) {
                        o.put("merged", metadataPolicy.toJSONObject());
                }

                public void recordMetadata(final JSONObject metadata) {
                        o.put("metadata", metadata);
                }

                public void recordResolvedMetadata(final JSONObject metadata) {
                        o.put("resolved", metadata);
                }

                public void testRecordInvalidPolicyError(final String message) {
                        o.put("error", "invalid_policy");
                        o.put("error_description", "Subordinate policy merge error: " + message);
                }

                public void testRecordInvalidMetadataError(final String message) {
                        o.put("error", "invalid_metadata");
                        o.put("error_description", message);
                }

                public Map<String, Object> toJSONObject() {
                        return o;
                }
        }


        @Test
        public void testListCombinations() throws Exception {

                Output output = new Output();

                List<OperatorName> operatorNames = StandardOperators.INSTANCE.processingOrder();

                int testNumber = 1;

                for (int n=0; n < operatorNames.size(); n++) {

                        Combinations combinations = new Combinations(operatorNames.size(), 2);

                        for (int[] combi: combinations) {
                                for (int k: combi) {

                                        OperatorName operatorName_1 = operatorNames.get(n);
                                        OperatorName operatorName_2 = operatorNames.get(k);

                                        Operator operator_1 = StandardOperators.INSTANCE.createForName(operatorName_1);
                                        Operator operator_2 = StandardOperators.INSTANCE.createForName(operatorName_2);

                                        if (STRING_PARAM.contains(operatorName_1) && STRING_PARAM.contains(operatorName_2)) {

                                                for (String metadataParam: Arrays.asList("RS256", "EdDSA", null)) {

                                                        for (boolean[] essential: Arrays.asList(new boolean[]{false, false}, new boolean[]{true, false}, new boolean[]{false, true},  new boolean[]{true, true})) {

                                                                TestVector testVector = output.createTestVector(testNumber++);
                                                                testVector.recordCombination(operatorNames.get(n), operatorNames.get(k), essential[0] || essential[1]);

                                                                MetadataPolicy taPolicy = composePolicy_stringMetadataParameter(operator_1, essential[0]);
                                                                MetadataPolicy intPolicy = composePolicy_stringMetadataParameter(operator_2, essential[1]);

                                                                testVector.recordTrustAnchorPolicy(taPolicy);
                                                                testVector.recordIntermediatePolicy(intPolicy);

                                                                MetadataPolicy mergedPolicy = taPolicy.mergeSubordinate(intPolicy);
                                                                testVector.recordMergedPolicy(mergedPolicy);

                                                                JSONObject metadata = new JSONObject();
                                                                if (metadataParam != null) {
                                                                        metadata.put("id_token_signed_response_alg", metadataParam);
                                                                }
                                                                testVector.recordMetadata(metadata);

                                                                try {
                                                                        JSONObject resolvedMetadata = mergedPolicy.apply(metadata);
                                                                        testVector.recordResolvedMetadata(resolvedMetadata);
                                                                } catch (PolicyViolationException e) {
                                                                        testVector.testRecordInvalidMetadataError(e.getMessage());
                                                                }
                                                        }
                                                }
                                        }

                                        if (ValueOperator.NAME.equals(operatorName_1) && STRING_PARAM.contains(operatorName_1) && STRING_PARAM.contains(operatorName_2)) {

                                                for (String metadataParam: Arrays.asList("https://example.com/logo.png", "https://images.example.com/logo.jpg", null)) {

                                                        TestVector testVector = output.createTestVector(testNumber++);
                                                        testVector.recordCombination(operatorNames.get(n), operatorNames.get(k), false);

                                                        MetadataPolicy taPolicy = composeValueNullPolicy();
                                                        MetadataPolicy intPolicy = composePolicy_stringNullableMetadataParameter(operator_2);

                                                        testVector.recordTrustAnchorPolicy(taPolicy);
                                                        testVector.recordIntermediatePolicy(intPolicy);

                                                        JSONObject metadata = new JSONObject();
                                                        if (metadataParam != null) {
                                                                metadata.put("logo_uri", metadataParam);
                                                        }

                                                        MetadataPolicy mergedPolicy;
                                                        try {
                                                                mergedPolicy = taPolicy.mergeSubordinate(intPolicy);
                                                        } catch (PolicyViolationException e) {
                                                                testVector.recordMetadata(metadata); // always  output
                                                                testVector.testRecordInvalidPolicyError(e.getMessage());
                                                                continue;
                                                        }
                                                        testVector.recordMergedPolicy(mergedPolicy);

                                                        testVector.recordMetadata(metadata);

                                                        try {
                                                                JSONObject resolvedMetadata = mergedPolicy.apply(metadata);
                                                                testVector.recordResolvedMetadata(resolvedMetadata);
                                                        } catch (PolicyViolationException e) {
                                                                testVector.testRecordInvalidMetadataError(e.getMessage());
                                                        }
                                                }
                                        }

                                        if (ARRAY_PARAM.contains(operatorName_1) && ARRAY_PARAM.contains(operatorName_2)) {

                                                for (int[] comboNumJSONArrayItems: new Combinations(3, 2)) {

                                                        for (List<String> metadataParam: Arrays.asList(
                                                                        Collections.singletonList("authorization_code"),
                                                                        Collections.singletonList("password"),
                                                                        Arrays.asList("authorization_code", "refresh_token"),
                                                                        Arrays.asList("authorization_code", "password"),
                                                                        Collections.<String>emptyList(),
                                                                        null)) {

                                                                assert 2 == comboNumJSONArrayItems.length;

                                                                for (boolean[] essential: Arrays.asList(new boolean[]{false, false}, new boolean[]{true, false}, new boolean[]{false, true},  new boolean[]{true, true})) {

                                                                        TestVector testVector = output.createTestVector(testNumber++);
                                                                        testVector.recordCombination(operatorNames.get(n), operatorNames.get(k), essential[0] || essential[1] );

                                                                        MetadataPolicy taPolicy = composePolicy_jsonArrayMetadataParameter(operatorName_1, comboNumJSONArrayItems[0], essential[0]);
                                                                        MetadataPolicy intPolicy = composePolicy_jsonArrayMetadataParameter(operatorName_2, comboNumJSONArrayItems[1], essential[1]);

                                                                        testVector.recordTrustAnchorPolicy(taPolicy);
                                                                        testVector.recordIntermediatePolicy(intPolicy);

                                                                        JSONObject metadata = new JSONObject();
                                                                        if (metadataParam != null) {
                                                                                metadata.put("grant_types", metadataParam);
                                                                        }

                                                                        MetadataPolicy mergedPolicy;
                                                                        try {
                                                                                mergedPolicy = taPolicy.mergeSubordinate(intPolicy);
                                                                        } catch (PolicyViolationException e) {
                                                                                testVector.recordMetadata(metadata); // always  output
                                                                                testVector.testRecordInvalidPolicyError(e.getMessage());
                                                                                continue;
                                                                        }

                                                                        testVector.recordMergedPolicy(mergedPolicy);
                                                                        testVector.recordMetadata(metadata);

                                                                        try {
                                                                                JSONObject resolvedMetadata = mergedPolicy.apply(metadata);
                                                                                testVector.recordResolvedMetadata(resolvedMetadata);
                                                                        } catch (PolicyViolationException e) {
                                                                                testVector.testRecordInvalidMetadataError(e.getMessage());
                                                                        }
                                                                }
                                                        }
                                                }
                                        }

                                        if (BOOLEAN_PARAM.contains(operatorName_1) && BOOLEAN_PARAM.contains(operatorName_2)) {

                                                for (int[] comboNumJSONArrayItems: new Combinations(3, 2)) {

                                                        for (Boolean metadataParam: Arrays.asList(true, false)) {

                                                                assert 2 == comboNumJSONArrayItems.length;

                                                                for (boolean[] operatorValue: Arrays.asList(new boolean[]{false, false}, new boolean[]{true, false}, new boolean[]{false, true},  new boolean[]{true, true})) {

                                                                        TestVector testVector = output.createTestVector(testNumber++);
                                                                        testVector.recordCombination(operatorNames.get(n), operatorNames.get(k), false);

                                                                        MetadataPolicy taPolicy = composePolicy_booleanMetadataParameter(operatorName_1, operatorValue[0]);
                                                                        MetadataPolicy intPolicy = composePolicy_booleanMetadataParameter(operatorName_1, operatorValue[1]);

                                                                        testVector.recordTrustAnchorPolicy(taPolicy);
                                                                        testVector.recordIntermediatePolicy(intPolicy);

                                                                        JSONObject metadata = new JSONObject();
                                                                        metadata.put("require_auth_time", metadataParam);

                                                                        MetadataPolicy mergedPolicy;
                                                                        try {
                                                                                mergedPolicy = taPolicy.mergeSubordinate(intPolicy);
                                                                        } catch (
                                                                                PolicyViolationException e) {
                                                                                testVector.recordMetadata(metadata); // always  output
                                                                                testVector.testRecordInvalidPolicyError(e.getMessage());
                                                                                continue;
                                                                        }

                                                                        testVector.recordMergedPolicy(mergedPolicy);
                                                                        testVector.recordMetadata(metadata);

                                                                        try {
                                                                                JSONObject resolvedMetadata = mergedPolicy.apply(metadata);
                                                                                testVector.recordResolvedMetadata(resolvedMetadata);
                                                                        } catch (
                                                                                PolicyViolationException e) {
                                                                                testVector.testRecordInvalidMetadataError(e.getMessage());
                                                                        }
                                                                }
                                                        }
                                                }
                                        }
                                }
                        }
                }

                output.write();
        }


        @Test
        @Ignore
        public void testCombinationsClass() {

                Iterator<int[]> it = new Combinations(7, 2).iterator();

                while (it.hasNext()) {

                        int[] next = it.next();
                        for (int i: next) {
                                System.out.print(i + " ");
                        }
                        System.out.println();
                }
        }
}
