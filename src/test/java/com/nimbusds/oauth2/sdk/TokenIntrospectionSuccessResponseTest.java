/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.auth.X509CertificateConfirmation;
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.*;
import com.nimbusds.oauth2.sdk.rar.Action;
import com.nimbusds.oauth2.sdk.rar.AuthorizationDetail;
import com.nimbusds.oauth2.sdk.rar.AuthorizationType;
import com.nimbusds.oauth2.sdk.rar.Location;
import com.nimbusds.oauth2.sdk.token.AccessTokenType;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;


class TokenIntrospectionSuccessResponseTest {


        @Test
        void example()
                throws Exception {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setContentType("application/json");
                String json =
                        "{\n" +
                                " \"active\": true,\n" +
                                " \"client_id\": \"l238j323ds-23ij4\",\n" +
                                " \"username\": \"jdoe\",\n" +
                                " \"scope\": \"read write dolphin\",\n" +
                                " \"sub\": \"Z5O3upPC88QrAjx00dis\",\n" +
                                " \"aud\": \"https://protected.example.net/resource\",\n" +
                                " \"iss\": \"https://server.example.com/\",\n" +
                                " \"exp\": 1419356238,\n" +
                                " \"iat\": 1419350238,\n" +
                                " \"extension_field\": \"twenty-seven\"\n" +
                                "}";
                httpResponse.setContent(json);

                TokenIntrospectionSuccessResponse response = TokenIntrospectionSuccessResponse.parse(httpResponse);
                assertTrue(response.indicatesSuccess());
                assertTrue(response.isActive());
                assertEquals(new ClientID("l238j323ds-23ij4"), response.getClientID());
                assertEquals("jdoe", response.getUsername());
                assertEquals(Scope.parse("read write dolphin"), response.getScope());
                assertEquals(new Subject("Z5O3upPC88QrAjx00dis"), response.getSubject());
                assertEquals(new Audience("https://protected.example.net/resource"), response.getAudience().get(0));
                assertEquals(1, response.getAudience().size());
                assertEquals(new Issuer("https://server.example.com/"), response.getIssuer());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1419356238L), response.getExpirationTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1419350238L), response.getIssueTime());
                assertNull(response.getX509CertificateSHA256Thumbprint());
                assertNull(response.getX509CertificateConfirmation());
                assertEquals("twenty-seven", response.toJSONObject().get("extension_field"));

                httpResponse = response.toHTTPResponse();

                response = TokenIntrospectionSuccessResponse.parse(httpResponse);
                assertTrue(response.indicatesSuccess());
                assertTrue(response.isActive());
                assertEquals(new ClientID("l238j323ds-23ij4"), response.getClientID());
                assertEquals("jdoe", response.getUsername());
                assertEquals(Scope.parse("read write dolphin"), response.getScope());
                assertEquals(new Subject("Z5O3upPC88QrAjx00dis"), response.getSubject());
                assertEquals(new Audience("https://protected.example.net/resource"), response.getAudience().get(0));
                assertEquals(1, response.getAudience().size());
                assertEquals(new Issuer("https://server.example.com/"), response.getIssuer());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1419356238L), response.getExpirationTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1419350238L), response.getIssueTime());
                assertNull(response.getX509CertificateSHA256Thumbprint());
                assertNull(response.getX509CertificateConfirmation());
                assertEquals("twenty-seven", response.toJSONObject().get("extension_field"));
        }


        @Test
        void builderMinimalActive()
                throws Exception {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .build();

                assertTrue(response.isActive());
                assertNull(response.getScope());
                assertNull(response.getClientID());
                assertNull(response.getUsername());
                assertNull(response.getTokenType());
                assertNull(response.getExpirationTime());
                assertNull(response.getIssueTime());
                assertNull(response.getNotBeforeTime());
                assertNull(response.getSubject());
                assertNull(response.getAudience());
                assertNull(response.getIssuer());
                assertNull(response.getJWTID());
                assertNull(response.getX509CertificateSHA256Thumbprint());
                assertNull(response.getX509CertificateConfirmation());
                assertNull(response.getAuthorizationDetails());

                JSONObject jsonObject = response.toJSONObject();
                assertTrue((Boolean)jsonObject.get("active"));
                assertEquals(1, jsonObject.size());

                HTTPResponse httpResponse = response.toHTTPResponse();

                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON.getBaseType(), httpResponse.getEntityContentType().getBaseType());
                jsonObject = httpResponse.getContentAsJSONObject();
                assertTrue((Boolean)jsonObject.get("active"));
                assertEquals(1, jsonObject.size());

                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertTrue(response.isActive());
                assertNull(response.getScope());
                assertNull(response.getClientID());
                assertNull(response.getUsername());
                assertNull(response.getTokenType());
                assertNull(response.getExpirationTime());
                assertNull(response.getIssueTime());
                assertNull(response.getNotBeforeTime());
                assertNull(response.getSubject());
                assertNull(response.getAudience());
                assertNull(response.getIssuer());
                assertNull(response.getJWTID());
                assertNull(response.getX509CertificateSHA256Thumbprint());
                assertNull(response.getX509CertificateConfirmation());
                assertNull(response.getAuthorizationDetails());
        }


        @Test
        void builderMinimalInactive()
                throws Exception {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(false)
                        .build();

                assertFalse(response.isActive());
                assertNull(response.getScope());
                assertNull(response.getClientID());
                assertNull(response.getUsername());
                assertNull(response.getTokenType());
                assertNull(response.getExpirationTime());
                assertNull(response.getIssueTime());
                assertNull(response.getNotBeforeTime());
                assertNull(response.getSubject());
                assertNull(response.getAudience());
                assertNull(response.getIssuer());
                assertNull(response.getJWTID());
                assertNull(response.getX509CertificateSHA256Thumbprint());
                assertNull(response.getX509CertificateConfirmation());
                assertNull(response.getAuthorizationDetails());

                JSONObject jsonObject = response.toJSONObject();
                assertFalse((Boolean)jsonObject.get("active"));
                assertEquals(1, jsonObject.size());

                HTTPResponse httpResponse = response.toHTTPResponse();

                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON.getBaseType(), httpResponse.getEntityContentType().getBaseType());
                jsonObject = httpResponse.getContentAsJSONObject();
                assertFalse((Boolean)jsonObject.get("active"));
                assertEquals(1, jsonObject.size());

                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertFalse(response.isActive());
                assertNull(response.getScope());
                assertNull(response.getClientID());
                assertNull(response.getUsername());
                assertNull(response.getTokenType());
                assertNull(response.getExpirationTime());
                assertNull(response.getIssueTime());
                assertNull(response.getNotBeforeTime());
                assertNull(response.getSubject());
                assertNull(response.getAudience());
                assertNull(response.getIssuer());
                assertNull(response.getJWTID());
                assertNull(response.getScope());
                assertNull(response.getClientID());
                assertNull(response.getUsername());
                assertNull(response.getTokenType());
                assertNull(response.getExpirationTime());
                assertNull(response.getIssueTime());
                assertNull(response.getNotBeforeTime());
                assertNull(response.getSubject());
                assertNull(response.getAudience());
                assertNull(response.getIssuer());
                assertNull(response.getJWTID());
                assertNull(response.getX509CertificateSHA256Thumbprint());
                assertNull(response.getX509CertificateConfirmation());
                assertNull(response.getAuthorizationDetails());
        }


        @Test
        void builderComplete()
                throws Exception {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .scope(Scope.parse("read write"))
                        .clientID(new ClientID("123"))
                        .username("alice")
                        .tokenType(AccessTokenType.BEARER)
                        .expirationTime(DateUtils.fromSecondsSinceEpoch(102030L))
                        .issueTime(DateUtils.fromSecondsSinceEpoch(203040L))
                        .notBeforeTime(DateUtils.fromSecondsSinceEpoch(304050L))
                        .subject(new Subject("alice.wonderland"))
                        .audience(Audience.create("456", "789"))
                        .issuer(new Issuer("https://c2id.com"))
                        .jwtID(new JWTID("xyz"))
                        .x509CertificateConfirmation(new X509CertificateConfirmation(new Base64URL("abc")))
                        .authorizationDetails(Collections.singletonList(new AuthorizationDetail.Builder(new AuthorizationType("example_api")).build()))
                        .parameter("ip", "10.20.30.40")
                        .build();

                assertTrue(response.isActive());
                assertEquals(Scope.parse("read write"), response.getScope());
                assertEquals(new ClientID("123"), response.getClientID());
                assertEquals("alice", response.getUsername());
                assertEquals(AccessTokenType.BEARER, response.getTokenType());
                assertEquals(DateUtils.fromSecondsSinceEpoch(102030L), response.getExpirationTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(203040L), response.getIssueTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(304050L), response.getNotBeforeTime());
                assertEquals(new Subject("alice.wonderland"), response.getSubject());
                assertEquals(Audience.create("456", "789"), response.getAudience());
                assertEquals(new Issuer("https://c2id.com"), response.getIssuer());
                assertEquals(new JWTID("xyz"), response.getJWTID());
                assertEquals(new Base64URL("abc"), response.getX509CertificateConfirmation().getValue());
                assertEquals(Collections.singletonList(new AuthorizationDetail.Builder(new AuthorizationType("example_api")).build()), response.getAuthorizationDetails());
                assertEquals("10.20.30.40", response.toJSONObject().get("ip"));

                assertEquals(15, response.toJSONObject().size());

                HTTPResponse httpResponse = response.toHTTPResponse();

                assertEquals(200, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8", httpResponse.getEntityContentType().toString());

                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertTrue(response.isActive());
                assertEquals(Scope.parse("read write"), response.getScope());
                assertEquals(new ClientID("123"), response.getClientID());
                assertEquals("alice", response.getUsername());
                assertEquals(AccessTokenType.BEARER, response.getTokenType());
                assertEquals(DateUtils.fromSecondsSinceEpoch(102030L), response.getExpirationTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(203040L), response.getIssueTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(304050L), response.getNotBeforeTime());
                assertEquals(new Subject("alice.wonderland"), response.getSubject());
                assertEquals(Audience.create("456", "789"), response.getAudience());
                assertEquals(new Issuer("https://c2id.com"), response.getIssuer());
                assertEquals(new JWTID("xyz"), response.getJWTID());
                assertEquals(new Base64URL("abc"), response.getX509CertificateConfirmation().getValue());
                assertEquals(Collections.singletonList(new AuthorizationDetail.Builder(new AuthorizationType("example_api")).build()), response.getAuthorizationDetails());
                assertEquals("10.20.30.40", response.toJSONObject().get("ip"));

                assertEquals(15, response.toJSONObject().size());
        }


        @Test
        void builderDeprecatedCnfX5t()
                throws Exception {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .scope(Scope.parse("read write"))
                        .x509CertificateSHA256Thumbprint(new Base64URL("abc"))
                        .build();

                assertTrue(response.isActive());
                assertEquals(Scope.parse("read write"), response.getScope());
                assertEquals(new Base64URL("abc"), response.getX509CertificateSHA256Thumbprint());

                assertEquals(3, response.toJSONObject().size());

                HTTPResponse httpResponse = response.toHTTPResponse();

                assertEquals(200, httpResponse.getStatusCode());
                assertEquals("application/json; charset=UTF-8", httpResponse.getEntityContentType().toString());

                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertTrue(response.isActive());
                assertEquals(Scope.parse("read write"), response.getScope());
                assertEquals(new Base64URL("abc"), response.getX509CertificateSHA256Thumbprint());

                assertEquals(3, response.toJSONObject().size());
        }


        @Test
        void mutualTLSExample()
                throws Exception {

                String json = "{" +
                        "  \"active\": true," +
                        "  \"iss\": \"https://server.example.com\"," +
                        "  \"sub\": \"ty.webb@example.com\"," +
                        "  \"exp\": 1493726400," +
                        "  \"nbf\": 1493722800," +
                        "  \"cnf\":{" +
                        "    \"x5t#S256\": \"bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2\"" +
                        "  }" +
                        "}";

                JSONObject jsonObject = JSONObjectUtils.parse(json);

                TokenIntrospectionSuccessResponse response = TokenIntrospectionSuccessResponse.parse(jsonObject);
                assertTrue(response.isActive());
                assertEquals(new Issuer("https://server.example.com"), response.getIssuer());
                assertEquals(new Subject("ty.webb@example.com"), response.getSubject());
                assertEquals(new Date(1493726400 * 1000L), response.getExpirationTime());
                assertEquals(new Date(1493722800 * 1000L), response.getNotBeforeTime());
                assertEquals(new Base64URL("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"), response.getX509CertificateConfirmation().getValue());
                assertEquals(new Base64URL("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"), response.getX509CertificateSHA256Thumbprint());
        }


        @Test
        void copyConstructorBuilder() {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .issuer(new Issuer("https://c2id.com"))
                        .subject(new Subject("alice"))
                        .scope(new Scope("openid", "email"))
                        .build();

                TokenIntrospectionSuccessResponse copy = new TokenIntrospectionSuccessResponse.Builder(response)
                        .build();

                assertEquals(response.isActive(), copy.isActive());
                assertEquals(response.getIssuer(), copy.getIssuer());
                assertEquals(response.getSubject(), copy.getSubject());
                assertEquals(response.getScope(), copy.getScope());

                assertEquals(response.toJSONObject(), copy.toJSONObject());
        }


        @Test
        void getParameters()
                throws Exception {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .issuer(new Issuer("https://c2id.com"))
                        .subject(new Subject("alice"))
                        .scope(new Scope("openid", "email"))
                        .build();

                JSONObject parameters = response.getParameters();
                assertTrue(JSONObjectUtils.getBoolean(parameters, "active"));
                assertEquals(response.getIssuer().getValue(), JSONObjectUtils.getString(parameters, "iss"));
                assertEquals(response.getSubject().getValue(), JSONObjectUtils.getString(parameters, "sub"));
                assertEquals(response.getScope().toString(), JSONObjectUtils.getString(parameters, "scope"));
                assertEquals(4, parameters.size());

                // modify subject
                parameters.put("sub", "bob");

                // change reflected in response object
                assertEquals(new Subject("bob"), response.getSubject());
        }


        @Test
        void getStringParameter() {

                Date iat = new Date();

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .issuer(new Issuer("https://c2id.com"))
                        .issueTime(iat)
                        .subject(new Subject("alice"))
                        .scope(new Scope("openid", "email"))
                        .build();

                assertEquals("alice", response.getStringParameter("sub"));
                assertNull(response.getStringParameter("iat")); // not string
        }


        @Test
        void getBooleanParameter()
                throws Exception {

                Date iat = new Date();

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .issuer(new Issuer("https://c2id.com"))
                        .issueTime(iat)
                        .subject(new Subject("alice"))
                        .scope(new Scope("openid", "email"))
                        .build();

                assertTrue(response.getBooleanParameter("active"));
                try {
                        response.getBooleanParameter("iat");
                } catch (ParseException e) {
                        assertEquals("Unexpected type of JSON object member with key iat", e.getMessage());
                }
        }


        @Test
        void getNumberParameter() {

                Date iat = new Date(new Date().getTime() / 1000 * 1000);

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .issuer(new Issuer("https://c2id.com"))
                        .issueTime(iat)
                        .subject(new Subject("alice"))
                        .scope(new Scope("openid", "email"))
                        .build();

                assertEquals(iat.getTime() / 1000L, response.getNumberParameter("iat").longValue());

                assertNull(response.getNumberParameter("sub")); // invalid number
        }


        @Test
        void getStringListParameter() {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .issuer(new Issuer("https://c2id.com"))
                        .subject(new Subject("alice"))
                        .scope(new Scope("openid", "email"))
                        .parameter("claims", Arrays.asList("email", "email_verified"))
                        .build();

                assertEquals(Arrays.asList("email", "email_verified"), response.getStringListParameter("claims"));

                assertNull(response.getStringListParameter("sub")); // invalid string list
        }


        @Test
        void getJSONObjectParameter() {

                JSONObject data = new JSONObject();
                data.put("ip", "192.168.0.1");

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .issuer(new Issuer("https://c2id.com"))
                        .subject(new Subject("alice"))
                        .scope(new Scope("openid", "email"))
                        .parameter("data", data)
                        .build();

                assertEquals(data, response.getJSONObjectParameter("data"));

                assertNull(response.getJSONObjectParameter("sub")); // invalid parameter
        }


        @Test
        void dPoP()
                throws Exception {

                Base64URL jkt = new Base64URL("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
                JWKThumbprintConfirmation cnf = new JWKThumbprintConfirmation(jkt);
                assertEquals(jkt, cnf.getValue());

                Subject subject = new Subject("alice");
                Scope scope = new Scope("read", "write");

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .subject(subject)
                        .scope(scope)
                        .jwkThumbprintConfirmation(cnf)
                        .build();

                assertEquals(cnf, response.getJWKThumbprintConfirmation());

                JSONObject jsonObject = response.toJSONObject();
                assertTrue(JSONObjectUtils.getBoolean(jsonObject, "active"));
                assertEquals(subject.getValue(), jsonObject.get("sub"));
                assertEquals(scope.toString(), jsonObject.get("scope"));
                JSONObject cnfObject = JSONObjectUtils.getJSONObject(jsonObject, "cnf");
                assertEquals(jkt.toString(), JSONObjectUtils.getString(cnfObject, "jkt"));
                assertEquals(1, cnfObject.size());
                assertEquals(4, jsonObject.size());

                response = TokenIntrospectionSuccessResponse.parse(jsonObject);

                assertEquals(cnf, response.getJWKThumbprintConfirmation());
        }


        @Test
        void dPoPNone() {

                Subject subject = new Subject("alice");
                Scope scope = new Scope("read", "write");

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .subject(subject)
                        .scope(scope)
                        .build();

                assertNull(response.getJWKThumbprintConfirmation());
        }


        @Test
        void dPoPBuilderNull() {

                Subject subject = new Subject("alice");
                Scope scope = new Scope("read", "write");

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .subject(subject)
                        .scope(scope)
                        .jwkThumbprintConfirmation(null)
                        .build();

                assertNull(response.getJWKThumbprintConfirmation());
        }


        @Test
        void dPoPExample()
                throws Exception {

                String json = "{" +
                        "\"active\": true," +
                        "\"sub\":\"someone@example.com\"," +
                        "\"iss\":\"https://server.example.com\"," +
                        "\"nbf\":1562262611," +
                        "\"exp\":1562266216," +
                        "\"cnf\":{\"jkt\":\"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I\"}" +
                        "}";

                JSONObject jsonObject = JSONObjectUtils.parse(json);

                TokenIntrospectionSuccessResponse response = TokenIntrospectionSuccessResponse.parse(jsonObject);

                assertTrue(response.isActive());
                assertEquals(new Subject("someone@example.com"), response.getSubject());
                assertEquals(new Issuer("https://server.example.com"), response.getIssuer());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1562262611L), response.getNotBeforeTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1562266216L), response.getExpirationTime());

                Base64URL jkt = new Base64URL("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
                assertEquals(jkt, response.getJWKThumbprintConfirmation().getValue());
        }


        @Test
        void rarExample()
                throws Exception {

                String json = "{" +
                        "   \"active\": true," +
                        "   \"sub\": \"24400320\"," +
                        "   \"aud\": \"s6BhdRkqt3\"," +
                        "   \"exp\": 1311281970," +
                        "   \"acr\": \"psd2_sca\"," +
                        "   \"txn\": \"8b4729cc-32e4-4370-8cf0-5796154d1296\"," +
                        "   \"authorization_details\": [" +
                        "      {" +
                        "         \"type\": \"https://scheme.example.com/payment_initiation\"," +
                        "         \"actions\": [" +
                        "            \"initiate\"," +
                        "            \"status\"," +
                        "            \"cancel\"" +
                        "         ]," +
                        "         \"locations\": [" +
                        "            \"https://example.com/payments\"" +
                        "         ]," +
                        "         \"instructedAmount\": {" +
                        "            \"currency\": \"EUR\"," +
                        "            \"amount\": \"123.50\"" +
                        "         }," +
                        "         \"creditorName\": \"Merchant123\"," +
                        "         \"creditorAccount\": {" +
                        "            \"iban\": \"DE02100100109307118603\"" +
                        "         }," +
                        "         \"remittanceInformationUnstructured\": \"Ref Number Merchant\"" +
                        "      }" +
                        "   ]," +
                        "   \"debtorAccount\": {" +
                        "      \"iban\": \"DE40100100103307118608\"," +
                        "      \"user_role\": \"owner\"" +
                        "   }" +
                        "}";

                TokenIntrospectionSuccessResponse response = TokenIntrospectionSuccessResponse.parse(JSONObjectUtils.parse(json));

                assertTrue(response.isActive());

                assertEquals(new Subject("24400320"), response.getSubject());
                assertEquals(Collections.singletonList(new Audience("s6BhdRkqt3")), response.getAudience());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1311281970L), response.getExpirationTime());
                assertEquals(new ACR("psd2_sca").getValue(), response.getStringParameter("acr"));
                assertEquals("8b4729cc-32e4-4370-8cf0-5796154d1296", response.getStringParameter("txn"));

                List<AuthorizationDetail> authorizationDetails = response.getAuthorizationDetails();

                AuthorizationDetail paymentInitiation = authorizationDetails.get(0);

                assertEquals(new AuthorizationType(URI.create("https://scheme.example.com/payment_initiation")), paymentInitiation.getType());

                assertEquals(
                        Arrays.asList(new Action("initiate"), new Action("status"), new Action("cancel")),
                        paymentInitiation.getActions()
                );
                assertEquals(
                        Collections.singletonList(new Location(URI.create("https://example.com/payments"))),
                        paymentInitiation.getLocations()
                );

                JSONObject instructedAmount = paymentInitiation.getJSONObjectField("instructedAmount");
                assertEquals("EUR", instructedAmount.get("currency"));
                assertEquals("123.50", instructedAmount.get("amount"));
                assertEquals(2, instructedAmount.size());

                assertEquals("Merchant123", paymentInitiation.getStringField("creditorName"));

                JSONObject creditorAccount = paymentInitiation.getJSONObjectField("creditorAccount");
                assertEquals("DE02100100109307118603", creditorAccount.get("iban"));
                assertEquals(1, creditorAccount.size());

                assertEquals("Ref Number Merchant", paymentInitiation.getStringField("remittanceInformationUnstructured"));

                assertEquals(1, authorizationDetails.size());

                JSONObject debtorAccount = response.getJSONObjectParameter("debtorAccount");
                assertEquals("DE40100100103307118608", debtorAccount.get("iban"));
                assertEquals("owner", debtorAccount.get("user_role"));
                assertEquals(2, debtorAccount.size());
        }


        @Test
        void rfc9470Example()
                throws Exception {

                String json =
                        "{" +
                                "  \"active\": true," +
                                "  \"client_id\": \"s6BhdRkqt3\"," +
                                "  \"scope\": \"purchase\"," +
                                "  \"sub\": \"someone@example.net\"," +
                                "  \"aud\": \"https://rs.example.com\"," +
                                "  \"iss\": \"https://as.example.net\"," +
                                "  \"exp\": 1639528912," +
                                "  \"iat\": 1618354090," +
                                "  \"auth_time\": 1646340198," +
                                "  \"acr\": \"myACR\"" +
                                "}";

                TokenIntrospectionSuccessResponse response = TokenIntrospectionSuccessResponse.parse(JSONObjectUtils.parse(json));

                assertTrue(response.isActive());
                assertEquals(new ClientID("s6BhdRkqt3"), response.getClientID());
                assertEquals(new Scope("purchase"), response.getScope());
                assertEquals(new Subject("someone@example.net"), response.getSubject());
                assertEquals(Collections.singletonList(new Audience("https://rs.example.com")), response.getAudience());
                assertEquals(new Issuer("https://as.example.net"), response.getIssuer());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1639528912), response.getExpirationTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1618354090), response.getIssueTime());
                assertEquals(DateUtils.fromSecondsSinceEpoch(1646340198), response.getAuthenticationTime());
                assertEquals(new ACR("myACR"), response.getACR());
        }


        @Test
        void multipleAudiences()
                throws Exception {

                String json = "{" +
                        "\"active\": true," +
                        "\"aud\": [\"https://resource1.example.com\", \"https://resource2.example.com\"]" +
                        "}";

                TokenIntrospectionSuccessResponse response = TokenIntrospectionSuccessResponse.parse(JSONObjectUtils.parse(json));

                assertTrue(response.isActive());
                assertEquals(2, response.getAudience().size());
                assertEquals(new Audience("https://resource1.example.com"), response.getAudience().get(0));
                assertEquals(new Audience("https://resource2.example.com"), response.getAudience().get(1));

                HTTPResponse httpResponse = response.toHTTPResponse();
                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertTrue(response.isActive());
                assertEquals(2, response.getAudience().size());
                assertEquals(new Audience("https://resource1.example.com"), response.getAudience().get(0));
                assertEquals(new Audience("https://resource2.example.com"), response.getAudience().get(1));
        }


        @Test
        void emptyScope() {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .scope(new Scope())
                        .build();

                assertTrue(response.isActive());
                assertTrue(response.getScope().isEmpty());

                JSONObject jsonObject = response.toJSONObject();
                assertTrue((Boolean)jsonObject.get("active"));
                assertEquals(2, jsonObject.size());
        }


        @Test
        void multipleAuthorizationDetails()
                throws Exception {

                AuthorizationDetail detail1 = new AuthorizationDetail.Builder(new AuthorizationType("payment"))
                        .build();
                AuthorizationDetail detail2 = new AuthorizationDetail.Builder(new AuthorizationType("account_info"))
                        .build();

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .authorizationDetails(Arrays.asList(detail1, detail2))
                        .build();

                assertTrue(response.isActive());
                assertEquals(2, response.getAuthorizationDetails().size());
                assertEquals(detail1, response.getAuthorizationDetails().get(0));
                assertEquals(detail2, response.getAuthorizationDetails().get(1));

                HTTPResponse httpResponse = response.toHTTPResponse();
                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertTrue(response.isActive());
                assertEquals(2, response.getAuthorizationDetails().size());
                assertEquals(detail1, response.getAuthorizationDetails().get(0));
                assertEquals(detail2, response.getAuthorizationDetails().get(1));
        }


        @Test
        void customParametersPreservation()
                throws Exception {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .parameter("custom_param_1", "value_1")
                        .parameter("custom_param_2", 12345)
                        .parameter("custom_param_3", true)
                        .build();

                assertEquals("value_1", response.getStringParameter("custom_param_1"));
                assertEquals(12345, response.getNumberParameter("custom_param_2").intValue());
                assertTrue(response.getBooleanParameter("custom_param_3"));

                HTTPResponse httpResponse = response.toHTTPResponse();
                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertEquals("value_1", response.getStringParameter("custom_param_1"));
                assertEquals(12345, response.getNumberParameter("custom_param_2").intValue());
                assertTrue(response.getBooleanParameter("custom_param_3"));
        }


        @Test
        void builderAllNullOptionalParameters() {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .scope(null)
                        .clientID(null)
                        .username(null)
                        .tokenType(null)
                        .expirationTime(null)
                        .issueTime(null)
                        .notBeforeTime(null)
                        .subject(null)
                        .audience(null)
                        .issuer(null)
                        .jwtID(null)
                        .x509CertificateConfirmation(null)
                        .jwkThumbprintConfirmation(null)
                        .authorizationDetails(null)
                        .build();

                assertTrue(response.isActive());
                assertNull(response.getScope());
                assertNull(response.getClientID());
                assertNull(response.getUsername());
                assertNull(response.getTokenType());
                assertNull(response.getExpirationTime());
                assertNull(response.getIssueTime());
                assertNull(response.getNotBeforeTime());
                assertNull(response.getSubject());
                assertNull(response.getAudience());
                assertNull(response.getIssuer());
                assertNull(response.getJWTID());
                assertNull(response.getX509CertificateConfirmation());
                assertNull(response.getJWKThumbprintConfirmation());
                assertNull(response.getAuthorizationDetails());

                JSONObject jsonObject = response.toJSONObject();
                assertEquals(1, jsonObject.size());
                assertTrue((Boolean)jsonObject.get("active"));
        }


        @Test
        void parseInvalidActiveParameter() {

                String json = "{\"active\": \"not-a-boolean\"}";

                try {
                        TokenIntrospectionSuccessResponse.parse(JSONObjectUtils.parse(json));
                        fail("Expected ParseException");
                } catch (ParseException e) {
                        assertTrue(e.getMessage().contains("active"));
                }
        }


        @Test
        void notBeforeTimeInMinimalResponse()
                throws Exception {

                Date nbf = DateUtils.fromSecondsSinceEpoch(1234567890L);

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .notBeforeTime(nbf)
                        .build();

                assertTrue(response.isActive());
                assertEquals(nbf, response.getNotBeforeTime());

                HTTPResponse httpResponse = response.toHTTPResponse();
                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertTrue(response.isActive());
                assertEquals(nbf, response.getNotBeforeTime());
        }


        @Test
        void acrParameter()
                throws Exception {

                TokenIntrospectionSuccessResponse response = new TokenIntrospectionSuccessResponse.Builder(true)
                        .parameter("acr", "urn:mace:incommon:iap:silver")
                        .build();

                assertTrue(response.isActive());
                assertEquals("urn:mace:incommon:iap:silver", response.getStringParameter("acr"));

                HTTPResponse httpResponse = response.toHTTPResponse();
                response = TokenIntrospectionSuccessResponse.parse(httpResponse);

                assertTrue(response.isActive());
                assertEquals("urn:mace:incommon:iap:silver", response.getStringParameter("acr"));
        }


        @Test
        void parseNegativeAuthTime()
                throws Exception {

                String json =
                        "{" +
                                "\"active\": true," +
                                "\"auth_time\": -1" +
                                "}";

                TokenIntrospectionSuccessResponse response = TokenIntrospectionSuccessResponse.parse(JSONObjectUtils.parse(json));
                assertTrue(response.isActive());
                assertNull(response.getAuthenticationTime());
        }
}
