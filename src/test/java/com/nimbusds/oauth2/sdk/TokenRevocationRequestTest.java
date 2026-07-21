package com.nimbusds.oauth2.sdk;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic;
import com.nimbusds.oauth2.sdk.auth.ClientSecretPost;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.token.*;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.nimbusds.openid.connect.sdk.nativesso.DeviceSecret;
import com.nimbusds.openid.connect.sdk.nativesso.DeviceSecretToken;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URL;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;


class TokenRevocationRequestTest {


        @Test
        void withAccessTokenPublicClient()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new BearerAccessToken();

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, new ClientID("123"), token);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(token, request.getToken());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertNull(httpRequest.getAuthorization());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("123"), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(3, httpRequest.getBodyAsFormParameters().size());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());
        }


        @Test
        void withAccessTokenConfidentialClient()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new BearerAccessToken();
                ClientSecretBasic clientAuth = new ClientSecretBasic(new ClientID("123"), new Secret("secret"));

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, clientAuth, token);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth, request.getClientAuthentication());
                assertNull(request.getClientID());
                assertEquals(token, request.getToken());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(2, httpRequest.getBodyAsFormParameters().size());

                ClientSecretBasic basicAuth = ClientSecretBasic.parse(httpRequest.getAuthorization());
                assertEquals("123", basicAuth.getClientID().getValue());
                assertEquals("secret", basicAuth.getClientSecret().getValue());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth.getClientID(), request.getClientAuthentication().getClientID());
                assertEquals(clientAuth.getClientSecret(), ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());
        }


        @Test
        void withAccessTokenConfidentialClientMultipleAuthenticationCandidates()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new BearerAccessToken();
                ClientID clientID = new ClientID("123");
                Secret secret = new Secret("secret");

                ClientSecretBasic basicAuth = new ClientSecretBasic(clientID, secret);
                ClientSecretPost postAuth = new ClientSecretPost(clientID, secret);
                List<ClientAuthentication> clientAuthCandidates = Arrays.asList(basicAuth, postAuth);

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, clientAuthCandidates, token);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(basicAuth, request.getClientAuthentication());
                assertEquals(clientAuthCandidates, request.getClientAuthenticationCandidates());
                assertNull(request.getClientID());
                assertEquals(token, request.getToken());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("access_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList(clientID.getValue()), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(Collections.singletonList(secret.getValue()), httpRequest.getBodyAsFormParameters().get("client_secret"));
                assertEquals(4, httpRequest.getBodyAsFormParameters().size());

                ClientSecretBasic parsedBasic = ClientSecretBasic.parse(httpRequest.getAuthorization());
                assertEquals(clientID, parsedBasic.getClientID());
                assertEquals(secret, parsedBasic.getClientSecret());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientID, request.getClientAuthentication().getClientID());
                assertNull(request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(AccessToken.class, request.getToken());

                assertEquals(2, request.getClientAuthenticationCandidates().size());
                assertInstanceOf(ClientSecretBasic.class, request.getClientAuthenticationCandidates().get(0));
                assertInstanceOf(ClientSecretPost.class, request.getClientAuthenticationCandidates().get(1));
                assertEquals(clientID, request.getClientAuthenticationCandidates().get(0).getClientID());
                assertEquals(clientID, request.getClientAuthenticationCandidates().get(1).getClientID());
                assertEquals(secret, ((ClientSecretBasic)request.getClientAuthenticationCandidates().get(0)).getClientSecret());
                assertEquals(secret, ((ClientSecretPost)request.getClientAuthenticationCandidates().get(1)).getClientSecret());
        }


        @Test
        void withRefreshTokenPublicClient()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new RefreshToken();

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, new ClientID("123"), token);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(token, request.getToken());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertNull(httpRequest.getAuthorization());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("refresh_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("123"), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(3, httpRequest.getBodyAsFormParameters().size());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(RefreshToken.class, request.getToken());
        }


        @Test
        void withRefreshTokenPublicClientNullCustomParameters()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new RefreshToken();

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, new ClientID("123"), token, null);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(token, request.getToken());
                assertTrue(request.getCustomParameters().isEmpty());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("refresh_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("123"), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(3, httpRequest.getBodyAsFormParameters().size());
        }


        @Test
        void withRefreshTokenPublicClientCustomParameters()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new RefreshToken();
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("custom_param_1", Collections.singletonList("custom_value_1"));
                customParams.put("custom_param_2", Collections.singletonList("custom_value_2"));
                customParams.put("custom_param_3", Collections.singletonList("custom_value_3"));

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, new ClientID("123"), token, customParams);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(token, request.getToken());
                assertEquals(customParams, request.getCustomParameters());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertNull(httpRequest.getAuthorization());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("refresh_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("123"), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(Collections.singletonList("custom_value_1"), httpRequest.getBodyAsFormParameters().get("custom_param_1"));
                assertEquals(Collections.singletonList("custom_value_2"), httpRequest.getBodyAsFormParameters().get("custom_param_2"));
                assertEquals(Collections.singletonList("custom_value_3"), httpRequest.getBodyAsFormParameters().get("custom_param_3"));
                assertEquals(6, httpRequest.getBodyAsFormParameters().size());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(RefreshToken.class, request.getToken());
                assertEquals(customParams, request.getCustomParameters());
        }


        @Test
        void withDeviceSecretPublicClient()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                DeviceSecret deviceSecret = new DeviceSecret("WYqFXK7Q4HFnJv0hiT3Fgw.-oVkvSXgalUuMQDfEsh1lw");
                Token token = new DeviceSecretToken(deviceSecret);

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, new ClientID("123"), token);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(token, request.getToken());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertNull(httpRequest.getAuthorization());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("device_secret"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("123"), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(3, httpRequest.getBodyAsFormParameters().size());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(DeviceSecretToken.class, request.getToken());
        }


        @Test
        void withRefreshTokenConfidentialClient()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new RefreshToken();
                ClientSecretBasic clientAuth = new ClientSecretBasic(new ClientID("123"), new Secret("secret"));

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, clientAuth, token);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth, request.getClientAuthentication());
                assertEquals(token, request.getToken());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("refresh_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(2, httpRequest.getBodyAsFormParameters().size());

                ClientSecretBasic basicAuth = ClientSecretBasic.parse(httpRequest.getAuthorization());
                assertEquals("123", basicAuth.getClientID().getValue());
                assertEquals("secret", basicAuth.getClientSecret().getValue());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth.getClientID(), request.getClientAuthentication().getClientID());
                assertEquals(clientAuth.getClientSecret(), ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(RefreshToken.class, request.getToken());
        }


        @Test
        void withRefreshTokenClientSecretBasicNullCustomParameters()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new RefreshToken();
                ClientSecretBasic clientAuth = new ClientSecretBasic(new ClientID("123"), new Secret("secret"));
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("custom_param_1", Collections.singletonList("custom_value_1"));
                customParams.put("custom_param_2", Collections.singletonList("custom_value_2"));
                customParams.put("custom_param_3", Collections.singletonList("custom_value_3"));

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, Collections.singletonList(clientAuth), token, customParams);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth, request.getClientAuthentication());
                assertEquals(token, request.getToken());
                assertEquals(customParams, request.getCustomParameters());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("refresh_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("custom_value_1"), httpRequest.getBodyAsFormParameters().get("custom_param_1"));
                assertEquals(Collections.singletonList("custom_value_2"), httpRequest.getBodyAsFormParameters().get("custom_param_2"));
                assertEquals(Collections.singletonList("custom_value_3"), httpRequest.getBodyAsFormParameters().get("custom_param_3"));
                assertEquals(5, httpRequest.getBodyAsFormParameters().size());

                ClientSecretBasic basicAuth = ClientSecretBasic.parse(httpRequest.getAuthorization());
                assertEquals("123", basicAuth.getClientID().getValue());
                assertEquals("secret", basicAuth.getClientSecret().getValue());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth.getClientID(), request.getClientAuthentication().getClientID());
                assertEquals(clientAuth.getClientSecret(), ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(RefreshToken.class, request.getToken());
                assertEquals(customParams, request.getCustomParameters());
        }


        @Test
        void withRefreshTokenClientSecretBasicCustomParameters()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new RefreshToken();
                ClientSecretBasic clientAuth = new ClientSecretBasic(new ClientID("123"), new Secret("secret"));
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("custom_param_1", Collections.singletonList("custom_value_1"));
                customParams.put("custom_param_2", Collections.singletonList("custom_value_2"));
                customParams.put("custom_param_3", Collections.singletonList("custom_value_3"));

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, Collections.singletonList(clientAuth), token, customParams);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth, request.getClientAuthentication());
                assertEquals(token, request.getToken());
                assertEquals(customParams, request.getCustomParameters());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("refresh_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("custom_value_1"), httpRequest.getBodyAsFormParameters().get("custom_param_1"));
                assertEquals(Collections.singletonList("custom_value_2"), httpRequest.getBodyAsFormParameters().get("custom_param_2"));
                assertEquals(Collections.singletonList("custom_value_3"), httpRequest.getBodyAsFormParameters().get("custom_param_3"));
                assertEquals(5, httpRequest.getBodyAsFormParameters().size());

                ClientSecretBasic basicAuth = ClientSecretBasic.parse(httpRequest.getAuthorization());
                assertEquals("123", basicAuth.getClientID().getValue());
                assertEquals("secret", basicAuth.getClientSecret().getValue());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth.getClientID(), request.getClientAuthentication().getClientID());
                assertEquals(clientAuth.getClientSecret(), ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(RefreshToken.class, request.getToken());
                assertEquals(customParams, request.getCustomParameters());
        }


        @Test
        void withRefreshTokenClientSecretPostCustomParameters()
                throws Exception {

                URI endpointURI = new URI("https://c2id.com/token/revoke");
                Token token = new RefreshToken();
                ClientSecretPost clientAuth = new ClientSecretPost(new ClientID("123"), new Secret("secret"));
                Map<String, List<String>> customParams = new HashMap<>();
                customParams.put("custom_param_1", Collections.singletonList("custom_value_1"));
                customParams.put("custom_param_2", Collections.singletonList("custom_value_2"));
                customParams.put("custom_param_3", Collections.singletonList("custom_value_3"));

                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, Collections.singletonList(clientAuth), token, customParams);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth, request.getClientAuthentication());
                assertEquals(token, request.getToken());
                assertEquals(customParams, request.getCustomParameters());

                HTTPRequest httpRequest = request.toHTTPRequest();
                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI.toURL().toString(), httpRequest.getURL().toString());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());

                assertEquals(Collections.singletonList("123"), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(Collections.singletonList("secret"), httpRequest.getBodyAsFormParameters().get("client_secret"));
                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("refresh_token"), httpRequest.getBodyAsFormParameters().get("token_type_hint"));
                assertEquals(Collections.singletonList("custom_value_1"), httpRequest.getBodyAsFormParameters().get("custom_param_1"));
                assertEquals(Collections.singletonList("custom_value_2"), httpRequest.getBodyAsFormParameters().get("custom_param_2"));
                assertEquals(Collections.singletonList("custom_value_3"), httpRequest.getBodyAsFormParameters().get("custom_param_3"));
                assertEquals(7, httpRequest.getBodyAsFormParameters().size());

                assertNull(httpRequest.getAuthorization());

                request = TokenRevocationRequest.parse(httpRequest);
                assertEquals(endpointURI, request.getEndpointURI());
                assertEquals(clientAuth.getClientID(), request.getClientAuthentication().getClientID());
                assertEquals(clientAuth.getClientSecret(), ((ClientSecretPost)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientID());
                assertEquals(token.getValue(), request.getToken().getValue());
                assertInstanceOf(RefreshToken.class, request.getToken());
                assertEquals(customParams, request.getCustomParameters());
        }


        @Test
        void withUnknownTokenPublicClient()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("token", Collections.singletonList("abc"));
                queryParams.put("client_id", Collections.singletonList("123"));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                TokenRevocationRequest request = TokenRevocationRequest.parse(httpRequest);
                assertEquals("abc", request.getToken().getValue());
                assertInstanceOf(TypelessToken.class, request.getToken());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
        }


        @Test
        void withUnknownTokenConfidentialClient()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setAuthorization(new ClientSecretBasic(new ClientID("123"), new Secret("secret")).toHTTPAuthorizationHeader());
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("token", Collections.singletonList("abc"));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                TokenRevocationRequest request = TokenRevocationRequest.parse(httpRequest);
                assertEquals("abc", request.getToken().getValue());
                assertInstanceOf(TypelessToken.class, request.getToken());
                assertEquals(new ClientID("123"), request.getClientAuthentication().getClientID());
                assertEquals(new Secret("secret"), ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientID());
        }


        @Test
        void withUnsupportedTokenPublicClient()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("token", Collections.singletonList("abc"));
                queryParams.put("token_type_hint", Collections.singletonList("xxx"));
                queryParams.put("client_id", Collections.singletonList("123"));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                TokenRevocationRequest request = TokenRevocationRequest.parse(httpRequest);
                assertEquals("abc", request.getToken().getValue());
                assertInstanceOf(TypelessToken.class, request.getToken());
                assertNull(request.getClientAuthentication());
                assertEquals(new ClientID("123"), request.getClientID());
        }


        @Test
        void withUnsupportedTokenConfidentialClient()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setAuthorization(new ClientSecretBasic(new ClientID("123"), new Secret("secret")).toHTTPAuthorizationHeader());
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("token", Collections.singletonList("abc"));
                queryParams.put("token_type_hint", Collections.singletonList("xxx"));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                TokenRevocationRequest request = TokenRevocationRequest.parse(httpRequest);
                assertEquals("abc", request.getToken().getValue());
                assertInstanceOf(TypelessToken.class, request.getToken());
                assertEquals(new ClientID("123"), request.getClientAuthentication().getClientID());
                assertEquals(new Secret("secret"), ((ClientSecretBasic)request.getClientAuthentication()).getClientSecret());
                assertNull(request.getClientID());
        }


        @Test
        void constructorWithTypelessToken()
                throws Exception {

                URI endpointURI = URI.create("https://c2id.com/token/revoke");
                Token token = new TypelessToken(UUID.randomUUID().toString());
                TokenRevocationRequest request = new TokenRevocationRequest(endpointURI, new ClientID("123"), token);

                HTTPRequest httpRequest = request.toHTTPRequest();

                assertEquals(HTTPRequest.Method.POST, httpRequest.getMethod());
                assertEquals(endpointURI, httpRequest.getURI());
                assertEquals(ContentType.APPLICATION_URLENCODED.toString(), httpRequest.getEntityContentType().toString());
                assertNull(httpRequest.getAuthorization());

                assertEquals(Collections.singletonList(token.getValue()), httpRequest.getBodyAsFormParameters().get("token"));
                assertEquals(Collections.singletonList("123"), httpRequest.getBodyAsFormParameters().get("client_id"));
                assertEquals(2, httpRequest.getBodyAsFormParameters().size());
        }


        @Test
        void constructorRequireClientAuthentication() {

                try {
                        new TokenRevocationRequest(URI.create("https://c2id.com/token"), (ClientAuthentication)null, new BearerAccessToken());
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void constructorRequireNonEmptyClientAuthenticationCandidates() {

                try {
                        new TokenRevocationRequest(
                                URI.create("https://c2id.com/token"),
                                Collections.emptyList(),
                                new BearerAccessToken());
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The client authentication candidates must not be empty", e.getMessage());
                }
        }


        @Test
        void constructorRequireClientID() {

                try {
                        new TokenRevocationRequest(URI.create("https://c2id.com/token"), (ClientID)null, new BearerAccessToken());
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void parseMissingClientIdentification()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("token", Collections.singletonList("abc"));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                try {
                        TokenRevocationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("No client authentication or client_id parameter found", e.getMessage());
                }
        }


        @Test
        void parseInvalidClientAuthentication()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("token", Collections.singletonList("abc"));
                queryParams.put("client_id", Collections.singletonList("123"));
                queryParams.put("client_assertion_type", Collections.singletonList("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));
                queryParams.put("client_assertion", Collections.singletonList("not-a-jwt"));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                try {
                        TokenRevocationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid client_assertion JWT: Invalid serialized unsecured/JWS/JWE object: Missing part delimiters", e.getMessage());
                }
        }


        @Test
        void parseMultipleClientAuthenticationCandidates()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                ClientID clientID = new ClientID("123");
                Secret secret = new Secret("secret");
                ClientSecretBasic basicAuth = new ClientSecretBasic(clientID, secret);
                ClientSecretPost postAuth = new ClientSecretPost(clientID, secret);

                httpRequest.setBody("token=abc");
                basicAuth.applyTo(httpRequest);
                postAuth.applyTo(httpRequest);

                TokenRevocationRequest request = TokenRevocationRequest.parse(httpRequest);
                assertEquals("abc", request.getToken().getValue());
                assertInstanceOf(TypelessToken.class, request.getToken());
                assertEquals(clientID, request.getClientAuthentication().getClientID());
                assertNull(request.getClientID());

                assertEquals(2, request.getClientAuthenticationCandidates().size());
                assertInstanceOf(ClientSecretBasic.class, request.getClientAuthenticationCandidates().get(0));
                assertInstanceOf(ClientSecretPost.class, request.getClientAuthenticationCandidates().get(1));
                assertEquals(secret, ((ClientSecretBasic)request.getClientAuthenticationCandidates().get(0)).getClientSecret());
                assertEquals(secret, ((ClientSecretPost)request.getClientAuthenticationCandidates().get(1)).getClientSecret());
        }


        @Test
        void parseRejectMultipleClientAuthenticationCandidatesWithDifferentClientID()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                ClientSecretBasic basicAuth = new ClientSecretBasic(new ClientID("123"), new Secret("secret"));
                ClientSecretPost postAuth = new ClientSecretPost(new ClientID("456"), new Secret("secret"));

                httpRequest.setBody("token=abc");
                basicAuth.applyTo(httpRequest);
                postAuth.applyTo(httpRequest);

                try {
                        TokenRevocationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The client authentication methods have different client_id values", e.getMessage());
                        assertEquals(400, e.getErrorObject().getHTTPStatusCode());
                        assertEquals(OAuth2Error.INVALID_REQUEST.getCode(), e.getErrorObject().getCode());
                        assertEquals("Invalid request: The client authentication methods have different client_id values", e.getErrorObject().getDescription());
                }
        }


        @Test
        void parseMissingToken()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("client_id", Collections.singletonList("123"));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                try {
                        TokenRevocationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing required token parameter", e.getMessage());
                }
        }


        @Test
        void parseBlankToken()
                throws Exception {

                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, new URL("https://c2id.com/token/revoke"));
                httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                Map<String, List<String>> queryParams = new HashMap<>();
                queryParams.put("client_id", Collections.singletonList("123"));
                queryParams.put("token", Collections.singletonList(" "));
                httpRequest.setBody(URLUtils.serializeParameters(queryParams));

                try {
                        TokenRevocationRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing required token parameter", e.getMessage());
                }
        }


        @Test
        void constructorRequireTokenWithClientAuth() {

                try {
                        new TokenRevocationRequest(URI.create("https://c2id.com/token"), new ClientSecretBasic(new ClientID("123"), new Secret("secret")), null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }


        @Test
        void constructorRequireTokenWithClientID() {

                try {
                        new TokenRevocationRequest(URI.create("https://c2id.com/token"), new ClientID("123"), null);
                        fail();
                } catch (NullPointerException e) {
                        assertNull(e.getMessage());
                }
        }
}