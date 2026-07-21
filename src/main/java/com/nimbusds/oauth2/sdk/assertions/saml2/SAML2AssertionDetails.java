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

package com.nimbusds.oauth2.sdk.assertions.saml2;


import com.nimbusds.oauth2.sdk.assertions.AssertionDetails;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import net.jcip.annotations.Immutable;

import java.net.InetAddress;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;


/**
 * SAML 2.0 bearer assertion details for OAuth 2.0 client authentication and authorisation grants.
 * <p>Used for {@link com.nimbusds.oauth2.sdk.SAML2BearerGrant SAML 2.0 bearer
 * assertion grants}.
 * <p>Example SAML 2.0 assertion:
 * <pre>
 * &lt;Assertion IssueInstant="2010-10-01T20:07:34.619Z"
 *            ID="ef1xsbZxPV2oqjd7HTLRLIBlBb7"
 *            Version="2.0"
 *            xmlns="urn:oasis:names:tc:SAML:2.0:assertion"&gt;
 *     &lt;Issuer&gt;https://saml-idp.example.com&lt;/Issuer&gt;
 *     &lt;ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"&gt;
 *         [...omitted for brevity...]
 *     &lt;/ds:Signature&gt;
 *     &lt;Subject&gt;
 *         &lt;NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"&gt;
 *             brian@example.com
 *         &lt;/NameID&gt;
 *         &lt;SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"&gt;
 *             &lt;SubjectConfirmationData NotOnOrAfter="2010-10-01T20:12:34.619Z"
 *                                      Recipient="https://authz.example.net/token.oauth2"/&gt;
 *         &lt;/SubjectConfirmation&gt;
 *     &lt;/Subject&gt;
 *     &lt;Conditions&gt;
 *         &lt;AudienceRestriction&gt;
 *             &lt;Audience&gt;https://saml-sp.example.net&lt;/Audience&gt;
 *         &lt;/AudienceRestriction&gt;
 *     &lt;/Conditions&gt;
 *     &lt;AuthnStatement AuthnInstant="2010-10-01T20:07:34.371Z"&gt;
 *         &lt;AuthnContext&gt;
 *             &lt;AuthnContextClassRef&gt;urn:oasis:names:tc:SAML:2.0:ac:classes:X509&lt;/AuthnContextClassRef&gt;
 *         &lt;/AuthnContext&gt;
 *     &lt;/AuthnStatement&gt;
 * &lt;/Assertion&gt;
 * </pre>
 * <p>Related specifications:
 * <ul>
 *     <li>Security Assertion Markup Language (SAML) 2.0 Profile for OAuth 2.0
 *         Client Authentication and Authorization Grants (RFC 7522)
 * </ul>
 */
@Immutable
public class SAML2AssertionDetails extends AssertionDetails {


        /**
         * The subject format (optional).
         */
        private final String subjectFormat;


        /**
         * The subject authentication time (optional).
         */
        private final Date subjectAuthTime;


        /**
         * The subject Authentication Context Class Reference (ACR) (optional).
         */
        private final ACR subjectACR;


        /**
         * The time before which this assertion must not be accepted for processing (optional).
         */
        private final Date nbf;


        /**
         * The client IPv4 or IPv6 address (optional).
         */
        private final InetAddress clientAddress;


        /**
         * The attribute statement (optional).
         */
        private final Map<String, List<String>> attrStatement;


        /**
         * Creates a new SAML 2.0 bearer assertion details instance. The expiration time is set to
         * five minutes from the current system time. Generates a default identifier for the
         * assertion. The issue time is set to the current system time.
         *
         * @param issuer   The issuer. Must not be {@code null}.
         * @param subject  The subject. Must not be {@code null}.
         * @param audience The audience, typically the URI of the authorisation server's token
         *                 endpoint. Must not be {@code null}.
         */
        public SAML2AssertionDetails(final Issuer issuer,
                                     final Subject subject,
                                     final Audience audience) {

                this(issuer, subject, null, null, null, audience.toSingleAudienceList(),
                     new Date(new Date().getTime() + 5 * 60 * 1000L), null, new Date(),
                     new Identifier(), null, null);
        }


        /**
         * Creates a new SAML 2.0 bearer assertion details instance.
         *
         * @param issuer          The issuer. Must not be {@code null}.
         * @param subject         The subject. Must not be {@code null}.
         * @param subjectFormat   The subject format, {@code null} if not specified.
         * @param subjectAuthTime The subject authentication time, {@code null} if not specified.
         * @param subjectACR      The subject Authentication Context Class Reference (ACR),
         *                        {@code null} if not specified.
         * @param audience        The audience, typically including the URI of the authorisation
         *                        server's token endpoint. Must not be {@code null}.
         * @param exp             The expiration time. Must not be {@code null}.
         * @param nbf             The time before which the assertion must not be accepted for
         *                        processing, {@code null} if not specified.
         * @param iat             The time at which the assertion was issued. Must not be
         *                        {@code null}.
         * @param id              Unique identifier for the assertion. Must not be {@code null}.
         * @param clientAddress   The client address, {@code null} if not specified.
         * @param attrStatement   The attribute statement (in simplified form), {@code null} if not
         *                        specified.
         */
        public SAML2AssertionDetails(final Issuer issuer,
                                     final Subject subject,
                                     final String subjectFormat,
                                     final Date subjectAuthTime,
                                     final ACR subjectACR,
                                     final List<Audience> audience,
                                     final Date exp,
                                     final Date nbf,
                                     final Date iat,
                                     final Identifier id,
                                     final InetAddress clientAddress,
                                     final Map<String, List<String>> attrStatement) {

                super(issuer, subject, audience, Objects.requireNonNull(iat), exp, Objects.requireNonNull(id));
                this.subjectFormat = subjectFormat;
                this.subjectAuthTime = subjectAuthTime;
                this.subjectACR = subjectACR;
                this.clientAddress = clientAddress;
                this.nbf = nbf;
                this.attrStatement = attrStatement;
        }


        /**
         * Returns the optional subject format.
         *
         * @return The subject format, {@code null} if not specified.
         */
        public String getSubjectFormat() {
                return subjectFormat;
        }


        /**
         * Returns the optional subject authentication time.
         *
         * @return The subject authentication time, {@code null} if not specified.
         */
        public Date getSubjectAuthenticationTime() {
                return subjectAuthTime;
        }


        /**
         * Returns the optional subject Authentication Context Class Reference (ACR).
         *
         * @return The subject ACR, {@code null} if not specified.
         */
        public ACR getSubjectACR() {
                return subjectACR;
        }


        /**
         * Returns the optional not-before time.
         *
         * @return The not-before time, {@code null} if not specified.
         */
        public Date getNotBeforeTime() {
                return nbf;
        }


        /**
         * Returns the optional client address to which this assertion is bound.
         *
         * @return The client address, {@code null} if not specified.
         */
        public InetAddress getClientInetAddress() {
                return clientAddress;
        }


        /**
         * Returns the optional attribute statement.
         *
         * @return The attribute statement (in simplified form), {@code null} if not specified.
         */
        public Map<String, List<String>> getAttributeStatement() {
                return attrStatement;
        }
}
