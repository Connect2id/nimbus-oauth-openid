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

package com.nimbusds.oauth2.sdk.auth;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.TokenIntrospectionRequest;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.X509CertificateGenerator;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URL;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;


class ClientAuthenticationTest {


        // See issue 141
        @Test
        void parseClientSecretPostNullSecret()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://googleapis.com/oauth2/v3/token"));
                httpRequest.setContentType("application/x-www-form-urlencoded");
                httpRequest.setBody("code=4%2FiLoSjco7cxQJSnXBxaxaKCFGG0Au6Rm4H0ZrFV2-5jg&redirect_uri=https%3A%2F%2Fdevelopers.google.com%2Foauthplayground&client_id=407408718192.apps.googleusercontent.com&client_secret=&scope=&grant_type=authorization_code");

                ClientAuthentication auth = ClientAuthentication.parse(httpRequest);
                assertNull(auth);
        }


        @Test
        void parseClientSecretJWTNull()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://googleapis.com/oauth2/v3/token"));
                httpRequest.setContentType("application/x-www-form-urlencoded");
                httpRequest.setBody("code=4%2FiLoSjco7cxQJSnXBxaxaKCFGG0Au6Rm4H0ZrFV2-5jg&redirect_uri=https%3A%2F%2Fdevelopers.google.com%2Foauthplayground&client_assertion_type=&client_assertion=&scope=&grant_type=authorization_code");

                ClientAuthentication auth = ClientAuthentication.parse(httpRequest);
                assertNull(auth);
        }


        @Test
        void selfSignedClientCertificateAuthenticationFromCertOnly()
                throws Exception {

                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=123");
                httpRequest.setClientX509Certificate(clientCert);

                SelfSignedTLSClientAuthentication clientAuth = (SelfSignedTLSClientAuthentication)ClientAuthentication.parse(httpRequest);
                assertEquals(new ClientID("123"), clientAuth.getClientID());
                assertNull(clientAuth.getSSLSocketFactory());
                assertEquals(clientCert, clientAuth.getClientX509Certificate());
        }


        @Test
        void selfSignedClientCertificateAuthenticationWithSubjectAndRootParams()
                throws Exception {

                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=123");
                httpRequest.setClientX509Certificate(clientCert);
                httpRequest.setClientX509CertificateRootDN(clientCert.getIssuerX500Principal().getName());
                httpRequest.setClientX509CertificateSubjectDN(clientCert.getSubjectX500Principal().getName());

                SelfSignedTLSClientAuthentication clientAuth = (SelfSignedTLSClientAuthentication)ClientAuthentication.parse(httpRequest);
                assertEquals(new ClientID("123"), clientAuth.getClientID());
                assertNull(clientAuth.getSSLSocketFactory());
                assertEquals(clientCert, clientAuth.getClientX509Certificate());
        }


        @Test
        void selfSignedClientCertificateAuthenticationDetectIssuerMismatch()
                throws Exception {

                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=123");
                httpRequest.setClientX509Certificate(clientCert);
                httpRequest.setClientX509CertificateRootDN("cn=invalidIssuer");
                httpRequest.setClientX509CertificateSubjectDN(clientCert.getSubjectX500Principal().getName());

                try {
                        ClientAuthentication.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Client X.509 certificate issuer DN doesn't match HTTP request metadata", e.getMessage());
                }
        }


        @Test
        void selfSignedClientCertificateAuthenticationDetectSubjectMismatch()
                throws Exception {

                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=123");
                httpRequest.setClientX509Certificate(clientCert);
                httpRequest.setClientX509CertificateRootDN(clientCert.getIssuerX500Principal().getName());
                httpRequest.setClientX509CertificateSubjectDN("cn=invalidSubject");

                try {
                        ClientAuthentication.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Client X.509 certificate subject DN doesn't match HTTP request metadata", e.getMessage());
                }
        }


        @Test
        void tlsClientCertificateAuthentication()
                throws Exception {

                X509Certificate clientCert = X509CertificateGenerator.generateSelfSignedNotSelfIssuedCertificate("issuer", "client-123");

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=123");
                httpRequest.setClientX509Certificate(clientCert);
                httpRequest.setClientX509CertificateSubjectDN(clientCert.getSubjectDN().getName());

                PKITLSClientAuthentication clientAuth = (PKITLSClientAuthentication)ClientAuthentication.parse(httpRequest);
                assertEquals(new ClientID("123"), clientAuth.getClientID());
                assertNull(clientAuth.getSSLSocketFactory());
                assertEquals("CN=client-123", clientAuth.getClientX509CertificateSubjectDN());
        }


        @Test
        void clientAuthenticationNone()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=123");

                assertNull(ClientAuthentication.parse(httpRequest));
        }


        // https://bitbucket.org/connect2id/oauth-2.0-sdk-with-openid-connect-extensions/issues/274/clientauthenticationparse-should-return-no
        @Test
        void clientAuthenticationNoneWithClientCertificate()
                throws Exception {

                URI endpoint = URI.create("https://c2id.com/token/introspect");

                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();
                AccessToken clientAuthz = new BearerAccessToken();
                AccessToken introspectedToken = new BearerAccessToken();

                TokenIntrospectionRequest request = new TokenIntrospectionRequest(
                        endpoint,
                        clientAuthz,
                        introspectedToken);

                HTTPRequest httpRequest = request.toHTTPRequest();
                httpRequest.setClientX509Certificate(clientCert);

                assertNull(ClientAuthentication.parse(httpRequest));
        }


        @Test
        void parsePostWithNoContentType()
                throws Exception {

                // POST request with body but no Content-Type header set
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setBody("client_id=123&client_secret=secret");
                // No content type set — getEntityContentType() returns null

                // Should return null (no auth), not throw NPE
                assertNull(ClientAuthentication.parse(httpRequest));
        }


        @Test
        void parseGetRequestNoAuth()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/token"));

                assertNull(ClientAuthentication.parse(httpRequest));
        }


        @Test
        void parseGetRequestWithBasicAuth()
                throws Exception {

                ClientID clientID = new ClientID("my-client");
                Secret secret = new Secret("my-secret");
                ClientSecretBasic csb = new ClientSecretBasic(clientID, secret);

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/token"));
                csb.applyTo(httpRequest);

                ClientAuthentication auth = ClientAuthentication.parse(httpRequest);
                assertNotNull(auth);
                assertInstanceOf(ClientSecretBasic.class, auth);
                assertEquals(clientID, auth.getClientID());
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, auth.getMethod());
        }


        @Test
        void parseCandidatesReturnsNullForNoAuth()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("grant_type=authorization_code&code=abc123");

                List<ClientAuthentication> candidates = ClientAuthentication.parseCandidates(httpRequest);
                assertNull(candidates);
        }


        @Test
        void parseClientSecretBasic()
                throws Exception {

                ClientID clientID = new ClientID("my-client");
                Secret secret = new Secret("my-secret");
                ClientSecretBasic csb = new ClientSecretBasic(clientID, secret);

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("grant_type=client_credentials");
                csb.applyTo(httpRequest);

                ClientAuthentication auth = ClientAuthentication.parse(httpRequest);
                assertNotNull(auth);
                assertInstanceOf(ClientSecretBasic.class, auth);
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, auth.getMethod());
                assertEquals(clientID, auth.getClientID());
        }


        // iss559
        @Test
        void parseGetRequestWithBasicAuthCaseInsensitive()
                throws Exception {

                ClientID clientID = new ClientID("my-client");
                Secret secret = new Secret("my-secret");

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/token"));
                httpRequest.setAuthorization("basic " + Base64.encode(clientID.getValue() + ":" + secret.getValue()));

                ClientAuthentication auth = ClientAuthentication.parse(httpRequest);
                assertNotNull(auth);
                assertInstanceOf(ClientSecretBasic.class, auth);
                assertEquals(clientID, auth.getClientID());
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, auth.getMethod());

                httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/token"));
                httpRequest.setAuthorization("BASIC " + Base64.encode(clientID.getValue() + ":" + secret.getValue()));

                auth = ClientAuthentication.parse(httpRequest);
                assertNotNull(auth);
                assertInstanceOf(ClientSecretBasic.class, auth);
                assertEquals(clientID, auth.getClientID());
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, auth.getMethod());

                httpRequest = new HTTPRequest(HTTPRequest.Method.GET, new URL("https://c2id.com/token"));
                httpRequest.setAuthorization("invalid " + Base64.encode(clientID.getValue() + ":" + secret.getValue()));

                auth = ClientAuthentication.parse(httpRequest);
                assertNull(auth);
        }


        @Test
        void parseClientSecretPost()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=my-client&client_secret=my-secret&grant_type=client_credentials");

                ClientAuthentication auth = ClientAuthentication.parse(httpRequest);
                assertNotNull(auth);
                assertInstanceOf(ClientSecretPost.class, auth);
                assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_POST, auth.getMethod());
                assertEquals(new ClientID("my-client"), auth.getClientID());
        }


        @Test
        void parsePostWithJsonContentTypeNoAuth()
                throws Exception {

                // POST with JSON content type — should not attempt to parse body as form params
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_JSON);
                httpRequest.setBody("{\"client_id\":\"123\",\"client_secret\":\"secret\"}");

                assertNull(ClientAuthentication.parse(httpRequest));
        }


        @Test
        void tlsClientCertificateAuthenticationNoClientIdInBody()
                throws Exception {

                // Certificate present but no client_id in form body → no TLS auth
                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("grant_type=client_credentials");
                httpRequest.setClientX509Certificate(clientCert);

                assertNull(ClientAuthentication.parse(httpRequest));
        }


        @Test
        void parseCandidatesMultipleCandidatesBasicAndPost()
                throws Exception {

                ClientID clientID = new ClientID("my-client");
                Secret secret = new Secret("my-secret");
                ClientSecretBasic csb = new ClientSecretBasic(clientID, secret);

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=my-client&client_secret=my-secret&grant_type=client_credentials");
                csb.applyTo(httpRequest);

                List<ClientAuthentication> candidates = ClientAuthentication.parseCandidates(httpRequest);
                assertNotNull(candidates);
                assertEquals(2, candidates.size());
                assertInstanceOf(ClientSecretBasic.class, candidates.get(0));
                assertInstanceOf(ClientSecretPost.class, candidates.get(1));
                assertEquals(clientID, candidates.get(0).getClientID());
                assertEquals(clientID, candidates.get(1).getClientID());
        }


        @Test
        void parseCandidatesMultipleCandidatesBasicAndPostClientIDsDoNotMatch()
                throws Exception {

                ClientID clientID_1 = new ClientID("my-client-1");
                Secret secret = new Secret("my-secret");
                ClientSecretBasic csb = new ClientSecretBasic(clientID_1, secret);

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=my-client-2&client_secret=my-secret&grant_type=client_credentials");
                csb.applyTo(httpRequest);

                try {
                        ClientAuthentication.parseCandidates(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The client authentication methods have different client_id values", e.getMessage());
                }

                try {
                        ClientAuthentication.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The client authentication methods have different client_id values", e.getMessage());
                }
        }


        @Test
        void parseCandidatesMultipleCandidatesBasicAndPrivateKeyJWT()
                throws Exception {

                ClientID clientID = new ClientID("my-client");

                Secret secret = new Secret("my-secret");
                ClientSecretBasic csb = new ClientSecretBasic(clientID, secret);

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID("1")
                        .generate();
                PrivateKeyJWT pkw = new PrivateKeyJWT(clientID, URI.create("https://c2id.com"), JWSAlgorithm.PS256, rsaJWK.toPrivateKey(), rsaJWK.getKeyID(), null);

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("grant_type=client_credentials");
                csb.applyTo(httpRequest);
                pkw.applyTo(httpRequest);
                Set<String> formKeys = httpRequest.getBodyAsFormParameters().keySet();
                assertTrue(formKeys.contains("grant_type"));
                assertTrue(formKeys.contains("client_assertion_type"));
                assertTrue(formKeys.contains("client_assertion"));
                assertEquals(3, formKeys.size());

                List<ClientAuthentication> candidates = ClientAuthentication.parseCandidates(httpRequest);
                assertNotNull(candidates);
                assertEquals(2, candidates.size());
                assertInstanceOf(ClientSecretBasic.class, candidates.get(0));
                assertEquals(clientID, candidates.get(0).getClientID());
                assertEquals(secret, ((ClientSecretBasic)candidates.get(0)).getClientSecret());

                assertInstanceOf(PrivateKeyJWT.class, candidates.get(1));
                assertEquals(clientID, candidates.get(1).getClientID());
                assertEquals(pkw.getClientAssertion().serialize(), ((PrivateKeyJWT)candidates.get(1)).getClientAssertion().serialize());
        }


        @Test
        void parseCandidatesMultipleCandidatesBasicAndPrivateKeyJWTClientIDsDoNotMatch()
                throws Exception {

                ClientID clientID_1 = new ClientID("my-client-1");
                ClientID clientID_2 = new ClientID("my-client-2");

                Secret secret = new Secret("my-secret");
                ClientSecretBasic csb = new ClientSecretBasic(clientID_1, secret);

                RSAKey rsaJWK = new RSAKeyGenerator(2048)
                        .keyID("1")
                        .generate();
                PrivateKeyJWT pkw = new PrivateKeyJWT(clientID_2, URI.create("https://c2id.com"), JWSAlgorithm.PS256, rsaJWK.toPrivateKey(), rsaJWK.getKeyID(), null);

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("grant_type=client_credentials");
                csb.applyTo(httpRequest);
                pkw.applyTo(httpRequest);
                Set<String> formKeys = httpRequest.getBodyAsFormParameters().keySet();
                assertTrue(formKeys.contains("grant_type"));
                assertTrue(formKeys.contains("client_assertion_type"));
                assertTrue(formKeys.contains("client_assertion"));
                assertEquals(3, formKeys.size());

                try {
                        ClientAuthentication.parseCandidates(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The client authentication methods have different client_id values", e.getMessage());
                }

                try {
                        ClientAuthentication.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The client authentication methods have different client_id values", e.getMessage());
                }
        }


        @Test
        void parseCandidatesSelfSignedTLSAndPost()
                throws Exception {

                X509Certificate clientCert = X509CertificateGenerator.generateSampleClientCertificate();

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
                httpRequest.setBody("client_id=123&client_secret=my-secret");
                httpRequest.setClientX509Certificate(clientCert);

                List<ClientAuthentication> candidates = ClientAuthentication.parseCandidates(httpRequest);
                assertNotNull(candidates);
                assertEquals(2, candidates.size());
                assertInstanceOf(ClientSecretPost.class, candidates.get(0));
                assertInstanceOf(SelfSignedTLSClientAuthentication.class, candidates.get(1));
        }
}
