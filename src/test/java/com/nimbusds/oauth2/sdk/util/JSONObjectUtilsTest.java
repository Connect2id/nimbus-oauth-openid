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

package com.nimbusds.oauth2.sdk.util;


import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.client.ClientType;
import com.nimbusds.oauth2.sdk.id.Actor;
import net.minidev.json.JSONArray;
import net.minidev.json.JSONObject;
import net.minidev.json.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URL;
import java.net.URLDecoder;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


public class JSONObjectUtilsTest {


        public static JSONObject getTestJSONObject() {

                JSONObject o = new JSONObject();

                o.put("bool", true);
                o.put("int", 100);
                o.put("long", 500L);
                o.put("float", 3.14f);
                o.put("double", 3.1415d);
                o.put("string", "Alice");
                o.put("url", "http://server.example.com/cb/");
                o.put("email", "alice@wonderland.net");
                o.put("client_type", "public");
                o.put("aud", Arrays.asList("client-1", "client-2"));

                String json = o.toJSONString();
                JSONParser parser = new JSONParser(JSONParser.USE_HI_PRECISION_FLOAT);
                try {
                        return (JSONObject)parser.parse(json);
                } catch (net.minidev.json.parser.ParseException e) {
                        throw new RuntimeException(e);
                }
        }


        @Test
        void jsonObjectParse()
                throws Exception {

                String s = "{\"apples\":3, \"pears\":\"none\"}";

                JSONObject o = JSONObjectUtils.parse(s);

                assertEquals(Long.valueOf(3), (Long)o.get("apples"));
                assertEquals("none", o.get("pears"));
                assertEquals(2, o.size());
        }


        @Test
        void jsonObjectParseOrdered()
                throws Exception {

                Map<String, String> orderedMap = new LinkedHashMap<>();
                for (int i = 0; i < 10; i++) {
                        orderedMap.put(i + "-" + UUID.randomUUID(), "v" + i);
                }

                String json = JSONObject.toJSONString(orderedMap);

                LinkedHashMap<String, Object> parsedJSONObject = JSONObjectUtils.parseKeepingOrder(json);

                Iterator<String> it = parsedJSONObject.keySet().iterator();

                for (int i = 0; i < 10; i++) {
                        assertTrue(it.next().startsWith(i + "-"));
                }
        }


        @Test
        void parseWithTrailingWhiteSpace()
                throws Exception {

                assertEquals(0, JSONObjectUtils.parse("{} ").size());
                assertEquals(0, JSONObjectUtils.parse("{}\n").size());
                assertEquals(0, JSONObjectUtils.parse("{}\r\n").size());
        }


        @Test
        void jsonObjectParseException() {

                try {
                        JSONObjectUtils.parse("{\"apples\":3, ");
                        fail();
                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void jsonObjectObjectParseExceptionNull() {

                try {
                        JSONObjectUtils.parse(null);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The JSON string must not be null", e.getMessage());
                }
        }


        @Test
        void jsonObjectObjectParseExceptionNullEntity() {

                try {
                        JSONObjectUtils.parse("null");
                        fail();
                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void jsonObjectObjectParseExceptionEmptyString() {

                try {
                        JSONObjectUtils.parse("");
                        fail("Failed to raise exception");
                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void jsonObjectObjectParseExceptionWhitespaceString() {

                try {
                        JSONObjectUtils.parse(" ");
                        fail();
                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void getters()
                throws Exception {

                JSONObject o = getTestJSONObject();

                assertTrue(JSONObjectUtils.getBoolean(o, "bool"));
                assertEquals(100, JSONObjectUtils.getInt(o, "int"));
                assertEquals(500L, JSONObjectUtils.getLong(o, "long"));
                assertEquals(3.14f, JSONObjectUtils.getFloat(o, "float"), 0.0f);
                assertEquals(3.1415d, JSONObjectUtils.getDouble(o, "double"), 0.0d);
                assertEquals("Alice", JSONObjectUtils.getString(o, "string"));
                assertEquals("http://server.example.com/cb/", JSONObjectUtils.getURL(o, "url").toString());
                assertEquals("http://server.example.com/cb/", JSONObjectUtils.getURI(o, "url").toString());
                assertEquals("alice@wonderland.net", JSONObjectUtils.getString(o, "email"));
                assertEquals(ClientType.PUBLIC, JSONObjectUtils.getEnum(o, "client_type", ClientType.class));

                assertTrue(Arrays.asList("client-1", "client-2").containsAll(JSONObjectUtils.getList(o, "aud")));
                assertTrue(Arrays.asList("client-1", "client-2").containsAll(JSONObjectUtils.getJSONArray(o, "aud")));
        }


        @Test
        void numberGetter()
                throws Exception {

                JSONObject o = getTestJSONObject();

                assertEquals(100, JSONObjectUtils.getNumber(o, "int").intValue());
                assertEquals(500L, JSONObjectUtils.getNumber(o, "long").longValue());
                assertEquals(3.14f, JSONObjectUtils.getNumber(o, "float").floatValue(), 0.0f);
                assertEquals(3.1415d, JSONObjectUtils.getNumber(o, "double").doubleValue(), 0.0d);
        }


        @Test
        void parseBadStringArray() {

                JSONObject o = new JSONObject();
                o.put("array", Arrays.asList("apples", 10, true));

                try {
                        JSONObjectUtils.getStringArray(o, "array");
                        fail();
                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void parseStringList()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("fruit", Arrays.asList("apples", "pears", "plums"));

                String json = o.toJSONString();

                List<String> fruit = JSONObjectUtils.getStringList(JSONObjectUtils.parse(json), "fruit");

                assertEquals("apples", fruit.get(0));
                assertEquals("pears", fruit.get(1));
                assertEquals("plums", fruit.get(2));
                assertEquals(3, fruit.size());
        }


        @Test
        void parseBadStringList() {

                JSONObject o = new JSONObject();
                o.put("array", Arrays.asList("apples", 10, true));

                try {
                        JSONObjectUtils.getStringList(o, "array");
                        fail();
                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void parseStringSet()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("fruit", Arrays.asList("apples", "pears", "plums"));

                String json = o.toJSONString();

                Set<String> fruit = JSONObjectUtils.getStringSet(JSONObjectUtils.parse(json), "fruit");

                assertTrue(fruit.contains("apples"));
                assertTrue(fruit.contains("pears"));
                assertTrue(fruit.contains("plums"));
                assertEquals(3, fruit.size());
        }


        @Test
        void parseBadStringSet()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("fruit", Arrays.asList("apples", 10, true));

                String json = o.toJSONString();

                o = JSONObjectUtils.parse(json);

                try {
                        JSONObjectUtils.getStringSet(o, "fruit");
                        fail();
                } catch (ParseException e) {
                        // ok
                }
        }


        @Test
        void getBooleanDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();

                boolean def = false;
                assertEquals(def, JSONObjectUtils.getBoolean(o, "key", def));

                o.put("value", null);
                assertFalse(JSONObjectUtils.getBoolean(o, "key", def));

                boolean value = true;
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getBoolean(o, "key", def));
        }


        @Test
        void getIntDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();

                int def = 0;
                assertEquals(def, JSONObjectUtils.getInt(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getInt(o, "key", def));

                int value = 10;
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getInt(o, "key", def));
        }


        @Test
        void getLongDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();

                long def = 0;
                assertEquals(def, JSONObjectUtils.getLong(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getLong(o, "key", def));

                long value = 10;
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getLong(o, "key", def));
        }


        @Test
        void getFloatDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();

                float def = 0.0f;
                assertEquals(def, JSONObjectUtils.getFloat(o, "key", def), 0.0f);

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getFloat(o, "key", def), 0.0f);

                assertEquals(def, JSONObjectUtils.getFloat(o, "key", def), 0.0f);

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getFloat(o, "key", def), 0.0f);

                float value = 10.0f;
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getFloat(o, "key", def), 0.0f);
        }


        @Test
        void getDoubleDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();

                double def = 0.0d;
                assertEquals(def, JSONObjectUtils.getDouble(o, "key", def), 0.0d);

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getDouble(o, "key", def), 0.0d);

                double value = 10.0d;
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getDouble(o, "key", def), 0.0d);
        }


        @Test
        void getNumberDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getNumber(o, "key", null));

                Number def = 0L;
                assertEquals(def, JSONObjectUtils.getNumber(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getNumber(o, "key", def));

                Number value = 10L;
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getNumber(o, "key", null));

                assertEquals(value, JSONObjectUtils.getNumber(o, "key", def));
        }


        @Test
        void getStringDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getString(o, "key", null));

                String def = "";
                assertEquals(def, JSONObjectUtils.getString(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getString(o, "key", def));

                String value = "test";
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getString(o, "key", null));

                assertEquals(value, JSONObjectUtils.getString(o, "key", def));
        }


        @Test
        void getEnumDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getEnum(o, "key", ClientType.class, null));

                ClientType def = null;
                assertEquals(def, JSONObjectUtils.getEnum(o, "key", ClientType.class, def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getEnum(o, "key", ClientType.class, def));

                ClientType value = ClientType.CONFIDENTIAL;
                o.put("key", value.toString());
                assertEquals(value, JSONObjectUtils.getEnum(o, "key", ClientType.class, null));

                assertEquals(value, JSONObjectUtils.getEnum(o, "key", ClientType.class, def));
        }


        @Test
        void getURIDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getURI(o, "key", null));

                URI def = URI.create("https://c2id.com");
                assertEquals(def, JSONObjectUtils.getURI(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getURI(o, "key", def));

                URI value = URI.create("https://example.com");
                o.put("key", value.toString());
                assertEquals(value, JSONObjectUtils.getURI(o, "key", null));

                assertEquals(value, JSONObjectUtils.getURI(o, "key", def));
        }


        @Test
        void getURLDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getURL(o, "key", null));

                URL def = new URL("https://c2id.com");
                assertEquals(def, JSONObjectUtils.getURL(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getURL(o, "key", def));

                URL value = new URL("https://example.com");
                o.put("key", value.toString());
                assertEquals(value, JSONObjectUtils.getURL(o, "key", null));

                assertEquals(value, JSONObjectUtils.getURL(o, "key", def));
        }


        // https://bitbucket.org/connect2id/oauth-2.0-sdk-with-openid-connect-extensions/issues/460/
        // Java URI implements https://www.rfc-editor.org/rfc/rfc2396#section-2.4.3
        @Test
        void getURIWithUnencodedCurlyBrackets() {

                JSONObject o = new JSONObject();
                o.put("some_uri", "https://login.microsoftonline.com/{tenantid}/v2.0");

                try {
                        JSONObjectUtils.getURI(o, "some_uri");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal character in path at index 34: https://login.microsoftonline.com/{tenantid}/v2.0", e.getMessage());
                }
        }


        // https://bitbucket.org/connect2id/oauth-2.0-sdk-with-openid-connect-extensions/issues/460/
        // Java URI implements https://www.rfc-editor.org/rfc/rfc2396#section-2.4.3
        @Test
        void getURIWithEncodedCurlyBrackets()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("some_uri", "https://login.microsoftonline.com/%7Btenantid%7D/v2.0");

                URI uri = JSONObjectUtils.getURI(o, "some_uri");
                assertEquals("https://login.microsoftonline.com/%7Btenantid%7D/v2.0", uri.toString());

                String decodePath = URLDecoder.decode(uri.getPath(), "UTF-8");
                assertEquals("/{tenantid}/v2.0", decodePath);
        }


        @Test
        void getStringArrayDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getStringArray(o, "key", null));

                String[] def = {};
                assertArrayEquals(def, JSONObjectUtils.getStringArray(o, "key", def));

                o.put("key", null);
                assertArrayEquals(def, JSONObjectUtils.getStringArray(o, "key", def));

                JSONArray value = new JSONArray();
                value.add("a");
                value.add("b");
                o.put("key", value);
                assertArrayEquals(new String[]{"a", "b"}, JSONObjectUtils.getStringArray(o, "key", null));

                assertArrayEquals(new String[]{"a", "b"}, JSONObjectUtils.getStringArray(o, "key", def));
        }


        @Test
        void getJSONArrayDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getJSONArray(o, "key", null));

                JSONArray def = new JSONArray();
                assertEquals(def, JSONObjectUtils.getJSONArray(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getJSONArray(o, "key", def));

                JSONArray value = new JSONArray();
                value.add("a");
                value.add("b");
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getJSONArray(o, "key", null));

                assertEquals(value, JSONObjectUtils.getJSONArray(o, "key", def));
        }


        @Test
        void getListDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getList(o, "key", null));

                List<Object> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getList(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getList(o, "key", def));

                JSONArray value = new JSONArray();
                value.add("a");
                value.add("b");
                o.put("key", value);
                assertEquals(Arrays.asList("a", "b"), JSONObjectUtils.getList(o, "key", null));

                assertEquals(Arrays.asList("a", "b"), JSONObjectUtils.getList(o, "key", def));
        }


        @Test
        void getStringListDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getStringList(o, "key", null));

                List<String> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getStringList(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getStringList(o, "key", def));

                JSONArray value = new JSONArray();
                value.add("a");
                value.add("b");
                o.put("key", value);
                assertEquals(Arrays.asList("a", "b"), JSONObjectUtils.getStringList(o, "key", null));

                assertEquals(Arrays.asList("a", "b"), JSONObjectUtils.getStringList(o, "key", def));
        }


        @Test
        void getStringSetDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getStringSet(o, "key", null));

                Set<String> def = Collections.emptySet();
                assertEquals(def, JSONObjectUtils.getStringSet(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getStringSet(o, "key", def));

                JSONArray value = new JSONArray();
                value.add("a");
                value.add("b");
                o.put("key", value);
                assertEquals(new HashSet<>(Arrays.asList("a", "b")), JSONObjectUtils.getStringSet(o, "key", null));

                assertEquals(new HashSet<>(Arrays.asList("a", "b")), JSONObjectUtils.getStringSet(o, "key", def));
        }


        @Test
        void getJSONObjectDefaultValue()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getJSONObject(o, "key", null));

                JSONObject def = new JSONObject();
                assertEquals(def, JSONObjectUtils.getJSONObject(o, "key", def));

                o.put("key", null);
                assertEquals(def, JSONObjectUtils.getJSONObject(o, "key", def));

                JSONObject value = new JSONObject();
                o.put("key", value);
                assertEquals(value, JSONObjectUtils.getJSONObject(o, "key", null));

                assertEquals(value, JSONObjectUtils.getJSONObject(o, "key", def));
        }


        @Test
        void jwtClaimsSetToJSONObjectNull() {

                assertNull(JSONObjectUtils.toJSONObject((JWTClaimsSet)null));
        }


        @Test
        void jwtClaimsSetToJSONObjectEmpty() {

                assertTrue(JSONObjectUtils.toJSONObject(new JWTClaimsSet.Builder().build()).isEmpty());
        }


        @Test
        void jwtClaimsSetToJSONObjectConvert()
                throws Exception {

                // Date with second resolution
                Date iat = DateUtils.fromSecondsSinceEpoch(DateUtils.toSecondsSinceEpoch(new Date()));

                Map<String, Object> jsonObject = new HashMap<>();
                jsonObject.put("key-1", "value-1");

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .issueTime(iat)
                        .claim("obj", jsonObject)
                        .build();

                JSONObject out = JSONObjectUtils.toJSONObject(jwtClaimsSet);

                assertEquals(jwtClaimsSet.getSubject(), JSONObjectUtils.getString(out, "sub"));
                assertEquals(DateUtils.toSecondsSinceEpoch(jwtClaimsSet.getIssueTime()), JSONObjectUtils.getLong(out, "iat"));

                JSONObject obj = JSONObjectUtils.getJSONObject(out, "obj");
                assertEquals(jwtClaimsSet.getJSONObjectClaim("obj"), obj);
        }


        @Test
        void jwtClaimsSetToJSONObjectScenario()
                throws Exception {

                Map<String, Object> actObject = new HashMap<>();
                actObject.put("sub", "bob");

                actObject = com.nimbusds.jose.util.JSONObjectUtils.parse(JSONObject.toJSONString(actObject));

                JWTClaimsSet jwtClaimsSet = new JWTClaimsSet.Builder()
                        .subject("alice")
                        .claim("act", actObject)
                        .claim("scope", Arrays.asList("read", "write"))
                        .build();

                JSONObject jsonObject = new JSONObject(jwtClaimsSet.toJSONObject());

                // sub
                assertEquals("alice", JSONObjectUtils.getString(jsonObject, "sub"));

                // act
                Actor actor = Actor.parseTopLevel(jsonObject);
                assertEquals("bob", actor.getSubject().getValue());

                JSONObject actJSONObject = JSONObjectUtils.getJSONObject(jsonObject, "act");
                assertEquals("bob", JSONObjectUtils.getString(actJSONObject, "sub"));
                assertEquals(1, actJSONObject.size());

                // scope
                JSONArray jsonArray = JSONObjectUtils.getJSONArray(jsonObject, "scope");
                assertEquals(Arrays.asList("read", "write"), JSONArrayUtils.toStringList(jsonArray));
        }


        @Test
        void jwkSetToJSONObjectNull() {

                assertNull(JSONObjectUtils.toJSONObject((JWKSet)null));
        }


        @Test
        void jwkSetToJSONObjectConvert()
                throws Exception {

                OctetSequenceKey oct = new OctetSequenceKeyGenerator(256)
                        .keyIDFromThumbprint(true)
                        .generate();

                JWKSet jwkSet = new JWKSet(oct);

                JSONObject o = JSONObjectUtils.toJSONObject(jwkSet);

                assertEquals(jwkSet.toString(false), o.toJSONString());
        }


        @Test
        void getNonNegativeLongValid()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("key", 100L);

                assertEquals(100L, JSONObjectUtils.getNonNegativeLong(o, "key"));
        }


        @Test
        void getNonNegativeLongZero()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("key", 0L);

                assertEquals(0L, JSONObjectUtils.getNonNegativeLong(o, "key"));
        }


        @Test
        void getNonNegativeLongNegative() {

                JSONObject o = new JSONObject();
                o.put("key", -1L);

                try {
                        JSONObjectUtils.getNonNegativeLong(o, "key");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key key has negative value", e.getMessage());
                }
        }


        @Test
        void getNonNegativeLongNull() {

                JSONObject o = new JSONObject();
                o.put("key", null);

                try {
                        JSONObjectUtils.getNonNegativeLong(o, "key");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key key has null value", e.getMessage());
                }
        }


        @Test
        void getNonNegativeLongMissing() {

                JSONObject o = new JSONObject();

                try {
                        JSONObjectUtils.getNonNegativeLong(o, "key");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key key", e.getMessage());
                }
        }


        @Test
        void getNonNegativeLongDefaultValueMissing()
                throws Exception {

                JSONObject o = new JSONObject();

                long def = 10L;
                assertEquals(def, JSONObjectUtils.getNonNegativeLong(o, "key", def));
        }


        @Test
        void getNonNegativeLongDefaultValueNull()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("key", null);

                long def = 10L;
                assertEquals(def, JSONObjectUtils.getNonNegativeLong(o, "key", def));
        }


        @Test
        void getNonNegativeLongDefaultValueValid()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("key", 100L);

                long def = 10L;
                assertEquals(100L, JSONObjectUtils.getNonNegativeLong(o, "key", def));
        }


        @Test
        void getNonNegativeLongDefaultValueNegative() {

                JSONObject o = new JSONObject();
                o.put("key", -1L);

                long def = 10L;

                try {
                        JSONObjectUtils.getNonNegativeLong(o, "key", def);
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key key has negative value", e.getMessage());
                }
        }


        @Test
        void getJWSAlgList()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add("ES256");
                o.put("algs", algArray);

                List<JWSAlgorithm> algList = JSONObjectUtils.getJWSAlgList(o, "algs", false);

                assertEquals(JWSAlgorithm.RS256, algList.get(0));
                assertEquals(JWSAlgorithm.ES256, algList.get(1));
                assertEquals(2, algList.size());
        }


        @Test
        void getJWSAlgListDefaultValueMissing()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getJWSAlgList(o, "algs", false, null));

                List<JWSAlgorithm> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getJWSAlgList(o, "algs", false, def));
        }


        @Test
        void getJWSAlgListDefaultValueNull()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("algs", null);

                List<JWSAlgorithm> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getJWSAlgList(o, "algs", false, def));
        }


        @Test
        void getJWSAlgListDefaultValueValid()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add("ES256");
                o.put("algs", algArray);

                List<JWSAlgorithm> def = Collections.emptyList();
                List<JWSAlgorithm> algList = JSONObjectUtils.getJWSAlgList(o, "algs", false, def);

                assertEquals(JWSAlgorithm.RS256, algList.get(0));
                assertEquals(JWSAlgorithm.ES256, algList.get(1));
                assertEquals(2, algList.size());
        }


        @Test
        void getJWSAlgListDefaultValueUsedAndContainsNoneAllowNone()
                throws Exception {

                JSONObject o = new JSONObject();

                List<JWSAlgorithm> def = Collections.singletonList(new JWSAlgorithm("none"));
                assertEquals(def, JSONObjectUtils.getJWSAlgList(o, "algs", true, def));
        }


        @Test
        void getJWSAlgListDefaultValueUsedAndContainsNoneDoNotAllowNone()
                throws Exception {

                JSONObject o = new JSONObject();

                List<JWSAlgorithm> def = Collections.singletonList(new JWSAlgorithm("none"));
                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false, def);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("JWS algorithm must not be none", e.getMessage());
                }
        }


        @Test
        void getJWSAlgListDefaultValueNotUsedAndContainsNoneDoNotAllowNone()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add("ES256");
                o.put("algs", algArray);

                List<JWSAlgorithm> def = Collections.singletonList(new JWSAlgorithm("none"));

                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false, def);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("JWS algorithm must not be none", e.getMessage());
                }
        }


        @Test
        void getJWSAlgListInvalidType() {

                JSONObject o = new JSONObject();
                o.put("algs", 1);

                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected type of JSON object member with key algs", e.getMessage());
                }
        }


        @Test
        void getJWSAlgListJsonArrayWithNonStringElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add(123);
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false);
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs is not an array of strings", e.getMessage());
                }
        }


        @Test
        void getJWSAlgListJsonArrayWithNullElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add(null);
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false);
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWSAlgListJsonArrayWithEmptyElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add("");
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false);
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWSAlgListJsonArrayWithBlankElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add(" ");
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false);
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWSAlgListAllowNone()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add("none");
                o.put("algs", algArray);

                assertEquals(Arrays.asList(JWSAlgorithm.RS256, JWSAlgorithm.NONE), JSONObjectUtils.getJWSAlgList(o, "algs", true));
        }


        @Test
        void getJWSAlgListDoNotAllowNone() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RS256");
                algArray.add("none");
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWSAlgList(o, "algs", false);
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains JWS algorithm none", e.getMessage());
                }
        }


        @Test
        void getJWEAlgList()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RSA-OAEP-256");
                algArray.add("ECDH-ES+A128KW");
                o.put("algs", algArray);

                List<JWEAlgorithm> algList = JSONObjectUtils.getJWEAlgList(o, "algs");

                assertEquals(JWEAlgorithm.RSA_OAEP_256, algList.get(0));
                assertEquals(JWEAlgorithm.ECDH_ES_A128KW, algList.get(1));
                assertEquals(2, algList.size());
        }


        @Test
        void getJWEAlgListDefaultValueMissing()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getJWEAlgList(o, "algs", null));

                List<JWEAlgorithm> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getJWEAlgList(o, "algs", def));
        }


        @Test
        void getJWEAlgListDefaultValueNull()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("algs", null);

                List<JWEAlgorithm> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getJWEAlgList(o, "algs", def));
        }


        @Test
        void getJWEAlgListDefaultValueValid()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RSA-OAEP-256");
                algArray.add("ECDH-ES+A128KW");
                o.put("algs", algArray);

                List<JWEAlgorithm> def = Collections.emptyList();
                List<JWEAlgorithm> algList = JSONObjectUtils.getJWEAlgList(o, "algs", def);

                assertEquals(JWEAlgorithm.RSA_OAEP_256, algList.get(0));
                assertEquals(JWEAlgorithm.ECDH_ES_A128KW, algList.get(1));
                assertEquals(2, algList.size());
        }


        @Test
        void getJWEAlgListInvalidType() {

                JSONObject o = new JSONObject();
                o.put("algs", 1);

                try {
                        JSONObjectUtils.getJWEAlgList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected type of JSON object member with key algs", e.getMessage());
                }
        }


        @Test
        void getJWEAlgListJsonArrayWithNonStringElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RSA-OAEP-256");
                algArray.add(123);
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEAlgList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs is not an array of strings", e.getMessage());
                }
        }


        @Test
        void getJWEAlgListJsonArrayWithNullElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RSA-OAEP-256");
                algArray.add(null);
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEAlgList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWEAlgListJsonArrayWithEmptyElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RSA-OAEP-256");
                algArray.add("");
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEAlgList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWEAlgListJsonArrayWithBlankElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("RSA-OAEP-256");
                algArray.add(" ");
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEAlgList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWEEncList()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("A128GCM");
                algArray.add("A256GCM");
                o.put("algs", algArray);

                List<EncryptionMethod> algList = JSONObjectUtils.getJWEEncList(o, "algs");

                assertEquals(EncryptionMethod.A128GCM, algList.get(0));
                assertEquals(EncryptionMethod.A256GCM, algList.get(1));
                assertEquals(2, algList.size());
        }


        @Test
        void getJWEEncListDefaultValueMissing()
                throws Exception {

                JSONObject o = new JSONObject();
                assertNull(JSONObjectUtils.getJWEEncList(o, "algs", null));

                List<EncryptionMethod> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getJWEEncList(o, "algs", def));
        }


        @Test
        void getJWEEncListDefaultValueNull()
                throws Exception {

                JSONObject o = new JSONObject();
                o.put("algs", null);

                List<EncryptionMethod> def = Collections.emptyList();
                assertEquals(def, JSONObjectUtils.getJWEEncList(o, "algs", def));
        }


        @Test
        void getJWEEncListDefaultValueValid()
                throws Exception {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("A128GCM");
                algArray.add("A256GCM");
                o.put("algs", algArray);

                List<EncryptionMethod> def = Collections.emptyList();
                List<EncryptionMethod> algList = JSONObjectUtils.getJWEEncList(o, "algs", def);

                assertEquals(EncryptionMethod.A128GCM, algList.get(0));
                assertEquals(EncryptionMethod.A256GCM, algList.get(1));
                assertEquals(2, algList.size());
        }


        @Test
        void getJWEEncListInvalidType() {

                JSONObject o = new JSONObject();
                o.put("algs", 1);

                try {
                        JSONObjectUtils.getJWEEncList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected type of JSON object member with key algs", e.getMessage());
                }
        }


        @Test
        void getJWEEncListJsonArrayWithNonStringElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("A128GCM");
                algArray.add(123);
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEEncList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs is not an array of strings", e.getMessage());
                }
        }


        @Test
        void getJWEEncListJsonArrayWithNullElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("A128GCM");
                algArray.add(null);
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEEncList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWEEncListJsonArrayWithEmptyElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("A128GCM");
                algArray.add("");
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEEncList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }


        @Test
        void getJWEEncListJsonArrayWithBlankElement() {

                JSONObject o = new JSONObject();
                JSONArray algArray = new JSONArray();
                algArray.add("A128GCM");
                algArray.add(" ");
                o.put("algs", algArray);

                try {
                        JSONObjectUtils.getJWEEncList(o, "algs");
                        fail();
                } catch (ParseException e) {
                        assertEquals("JSON object member with key algs contains null or blank elements", e.getMessage());
                }
        }
}
