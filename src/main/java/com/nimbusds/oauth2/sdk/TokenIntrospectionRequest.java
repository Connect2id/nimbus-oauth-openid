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
 import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
 import com.nimbusds.oauth2.sdk.http.HTTPRequest;
 import com.nimbusds.oauth2.sdk.token.*;
 import com.nimbusds.oauth2.sdk.util.CollectionUtils;
 import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
 import com.nimbusds.oauth2.sdk.util.StringUtils;
 import com.nimbusds.oauth2.sdk.util.URLUtils;
 import net.jcip.annotations.Immutable;

 import java.net.URI;
 import java.util.*;


 /**
  * Token introspection request. Used by a protected resource to get the authorisation for a received
  * access token. May also be used by clients to get the authorisation for a refresh token.
  * <p>The caller may be required to authenticate itself with a
  * {@link ClientAuthentication client authentication} method, such as
  * {@link com.nimbusds.oauth2.sdk.auth.ClientSecretBasic client_secret_basic}, or to present a
  * dedicated {@link AccessToken access token}.
  * <p>Example token introspection request, where the protected resource
  * authenticates with a secret (the token type is also hinted):
  * <pre>
  * POST /introspect HTTP/1.1
  * Host: server.example.com
  * Accept: application/json
  * Content-Type: application/x-www-form-urlencoded
  * Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
  * token=mF_9.B5f-4.1JqM&amp;token_type_hint=access_token
  * </pre>
  * <p>Example token introspection request, where the protected resource
  * presents a bearer token:
  * <pre>
  * POST /introspect HTTP/1.1
  * Host: server.example.com
  * Accept: application/json
  * Content-Type: application/x-www-form-urlencoded
  * Authorization: Bearer 23410913-abewfq.123483
  * token=2YotnFZFEjr1zCsicMWpAA
  * </pre>
  * <p>Related specifications:
  * <ul>
  *     <li>OAuth 2.0 Token Introspection (RFC 7662)
  * </ul>
  */
 @Immutable
 public class TokenIntrospectionRequest extends AbstractOptionallyAuthenticatedRequest {


         /**
          * The token to introspect.
          */
         private final Token token;


         /**
          * Optional access token to authorise the submitter.
          */
         private final AccessToken clientAuthz;


         /**
          * Optional additional parameters.
          */
         private final Map<String, List<String>> customParams;


         /**
          * Creates a new token introspection request.
          *
          * @param endpoint The URI of the token introspection endpoint. May be {@code null} if the
          *                 {@link #toHTTPRequest} method is not going to be used.
          * @param token    The access or refresh token to introspect. Must not be {@code null}.
          */
         public TokenIntrospectionRequest(final URI endpoint,
                                          final Token token) {

                 this(endpoint, token, null);
         }


         /**
          * Creates a new token introspection request.
          *
          * @param endpoint     The URI of the token introspection endpoint. May be {@code null} if
          *                     the {@link #toHTTPRequest} method is not going to be used.
          * @param token        The access or refresh token to introspect. Must not be {@code null}.
          * @param customParams Optional custom parameters, {@code null} if none.
          */
         public TokenIntrospectionRequest(final URI endpoint,
                                          final Token token,
                                          final Map<String, List<String>> customParams) {

                 super(endpoint, (ClientAuthentication)null);
                 this.token = Objects.requireNonNull(token);
                 this.clientAuthz = null;
                 this.customParams = customParams != null ? customParams : Collections.emptyMap();
         }


         /**
          * Creates a new token introspection request, including a client authentication for the
          * caller.
          *
          * @param endpoint   The URI of the token introspection endpoint. May be {@code null} if the
          *                   {@link #toHTTPRequest} method is not going to be used.
          * @param clientAuth The client authentication, {@code null} if none.
          * @param token      The access or refresh token to introspect. Must not be {@code null}.
          */
         public TokenIntrospectionRequest(final URI endpoint,
                                          final ClientAuthentication clientAuth,
                                          final Token token) {

                 this(endpoint, clientAuth, token, null);
         }


         /**
          * Creates a new token introspection request, including a client authentication for the
          * caller.
          *
          * @param endpoint     The URI of the token introspection endpoint. May be {@code null} if
          *                     the {@link #toHTTPRequest} method is not going to be used.
          * @param clientAuth   The client authentication, {@code null} if none.
          * @param token        The access or refresh token to introspect. Must not be {@code null}.
          * @param customParams Optional custom parameters, {@code null} if none.
          */
         public TokenIntrospectionRequest(final URI endpoint,
                                          final ClientAuthentication clientAuth,
                                          final Token token,
                                          final Map<String, List<String>> customParams) {

                 this(endpoint, clientAuth != null ? Collections.singletonList(clientAuth) : null, token, customParams);
         }


         /**
          * Creates a new token introspection request, including client authentication candidates for
          * the caller.
          *
          * @param endpoint             The URI of the token introspection endpoint. May be
          *                             {@code null} if the {@link #toHTTPRequest} method is not
          *                             going to be used.
          * @param clientAuthCandidates The client authentication candidates. Must not be
          *                             {@code null}.
          * @param token                The access or refresh token to introspect. Must not be
          *                             {@code null}.
          * @param customParams         Optional custom parameters, {@code null} if none.
          */
         public TokenIntrospectionRequest(final URI endpoint,
                                          final List<ClientAuthentication> clientAuthCandidates,
                                          final Token token,
                                          final Map<String, List<String>> customParams) {

                 super(endpoint, clientAuthCandidates);
                 this.token = Objects.requireNonNull(token);
                 this.clientAuthz = null;
                 this.customParams = customParams != null ? customParams : Collections.emptyMap();
         }


         /**
          * Creates a new token introspection request, including an access token to authorise the
          * caller.
          *
          * @param endpoint    The URI of the token introspection endpoint. May be {@code null} if
          *                    the {@link #toHTTPRequest} method is not going to be used.
          * @param clientAuthz The client authorisation, {@code null} if none.
          * @param token       The access or refresh token to introspect. Must not be {@code null}.
          */
         public TokenIntrospectionRequest(final URI endpoint,
                                          final AccessToken clientAuthz,
                                          final Token token) {

                 this(endpoint, clientAuthz, token, null);
         }


         /**
          * Creates a new token introspection request, including an access token to authorise the
          * caller.
          *
          * @param endpoint     The URI of the token introspection endpoint. May be {@code null} if
          *                     the {@link #toHTTPRequest} method is not going to be used.
          * @param clientAuthz  The client authorisation, {@code null} if none.
          * @param token        The access or refresh token to introspect. Must not be {@code null}.
          * @param customParams Optional custom parameters, {@code null} if none.
          */
         public TokenIntrospectionRequest(final URI endpoint,
                                          final AccessToken clientAuthz,
                                          final Token token,
                                          final Map<String, List<String>> customParams) {

                 super(endpoint, (ClientAuthentication)null);
                 this.token = Objects.requireNonNull(token);
                 this.clientAuthz = clientAuthz;
                 this.customParams = customParams != null ? customParams : Collections.emptyMap();
         }


         /**
          * Returns the client authorisation.
          *
          * @return The client authorisation as an access token, {@code null} if none.
          */
         public AccessToken getClientAuthorization() {

                 return clientAuthz;
         }


         /**
          * Returns the token to introspect. The {@code instanceof} operator can be used to infer the
          * token type. If it's neither {@link com.nimbusds.oauth2.sdk.token.AccessToken} nor
          * {@link com.nimbusds.oauth2.sdk.token.RefreshToken} the {@code token_type_hint} has not
          * been provided as part of the token revocation request.
          *
          * @return The token.
          */
         public Token getToken() {

                 return token;
         }


         /**
          * Returns the custom request parameters.
          *
          * @return The custom request parameters, empty map if none.
          */
         public Map<String, List<String>> getCustomParameters() {

                 return customParams;
         }


         @Override
         public HTTPRequest toHTTPRequest() {

                 if (getEndpointURI() == null) {
                         throw new SerializeException("The endpoint URI is not specified");
                 }

                 HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, getEndpointURI());
                 httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                 Map<String, List<String>> params = new HashMap<>();
                 params.put("token", Collections.singletonList(token.getValue()));

                 if (token instanceof AccessToken) {
                         params.put("token_type_hint", Collections.singletonList("access_token"));
                 } else if (token instanceof RefreshToken) {
                         params.put("token_type_hint", Collections.singletonList("refresh_token"));
                 }

                 params.putAll(customParams);

                 httpRequest.setBody(URLUtils.serializeParameters(params));

                 if (getClientAuthentication() != null) {
                         for (ClientAuthentication ca: getClientAuthenticationCandidates()) {
                                 ca.applyTo(httpRequest);
                         }
                 }

                 if (clientAuthz != null) {
                         httpRequest.setAuthorization(clientAuthz.toAuthorizationHeader());
                 }

                 return httpRequest;
         }


         /**
          * Parses a token introspection request from the specified HTTP request.
          *
          * @param httpRequest The HTTP request. Must not be {@code null}.
          *
          * @return The token introspection request.
          *
          * @throws ParseException If the HTTP request couldn't be parsed to a token introspection
          *                        request.
          */
         public static TokenIntrospectionRequest parse(final HTTPRequest httpRequest)
                 throws ParseException {

                 // Only HTTP POST accepted
                 httpRequest.ensureMethod(HTTPRequest.Method.POST);
                 httpRequest.ensureEntityContentType(ContentType.APPLICATION_URLENCODED);

                 Map<String, List<String>> params = httpRequest.getBodyAsFormParameters();

                 final String tokenValue = MultivaluedMapUtils.removeAndReturnFirstValue(params, "token");

                 if (StringUtils.isBlank(tokenValue)) {
                         throw new ParseException("Missing required token parameter");
                 }

                 // Detect the token type
                 final String tokenTypeHint = MultivaluedMapUtils.removeAndReturnFirstValue(params, "token_type_hint");

                 Token token;
                 if ("access_token".equals(tokenTypeHint)) {
                         token = new TypelessAccessToken(tokenValue);
                 } else if ("refresh_token".equals(tokenTypeHint)) {
                         token = new RefreshToken(tokenValue);
                 } else {
                         // Unknown or missing token_type_hint
                         //
                         // https://datatracker.ietf.org/doc/html/rfc7662#section-2.1
                         //    token_type_hint
                         //      OPTIONAL.  ... An authorization server MAY
                         //      ignore this parameter.
                         token = new TypelessToken(tokenValue);
                 }

                 // Important: auth methods mutually exclusive!

                 // Parse client authentication candidates, if any
                 List<ClientAuthentication> clientAuthCandidates;
                 try {
                         clientAuthCandidates = ClientAuthentication.parseCandidates(httpRequest);
                 } catch (ParseException e) {
                         throw new ParseException(e.getMessage(), OAuth2Error.INVALID_REQUEST.appendDescription(": " + e.getMessage()));
                 }

                 if (CollectionUtils.isNotEmpty(clientAuthCandidates)) {
                         for (ClientAuthentication ca: clientAuthCandidates) {
                                 for (String formParam: ca.getFormParameterNames()) {
                                         MultivaluedMapUtils.removeAndReturnFirstValue(params, formParam);
                                 }
                         }
                 }

                 // Parse optional client authz (token)
                 AccessToken clientAuthz = null;

                 if (clientAuthCandidates == null && httpRequest.getAuthorization() != null) {
                         clientAuthz = AccessToken.parse(httpRequest.getAuthorization(), AccessTokenType.BEARER);
                 }

                 URI uri = httpRequest.getURI();

                 if (clientAuthz != null) {
                         return new TokenIntrospectionRequest(uri, clientAuthz, token, params);
                 } else {
                         return new TokenIntrospectionRequest(uri, clientAuthCandidates, token, params);
                 }
         }
 }
