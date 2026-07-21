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

package com.nimbusds.openid.federation.sdk.registration;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.client.ClientInformation;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.federation.sdk.entities.*;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Explicit OpenID relying party / OAuth 2.0 client registration claims set.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0, section 12.2.3.
 * </ul>
 */
public class ExplicitClientRegistrationClaimsSet extends EntityWithMetadataClaimsSet {


        /**
         * The JWK set claim name.
         */
        public static final String JWKS_CLAIM_NAME = EntityStatementClaimsSet.JWKS_CLAIM_NAME;


        /**
         * The trust anchor claim name.
         */
        public static final String TRUST_ANCHOR_CLAIM_NAME = "trust_anchor";


        /**
         * The authority hints claim name.
         */
        public static final String AUTHORITY_HINTS_CLAIM_NAME = EntityConfigurationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME;


        /**
         * The critical claim name.
         */
        public static final String CRIT_CLAIM_NAME = EntityStatementClaimsSet.CRIT_CLAIM_NAME;


        /**
         * The names of the standard top-level claims.
         */
        private static final Set<String> STD_CLAIM_NAMES;


        /**
         * The names of the required top-level claims.
         */
        private static final Set<String> REQUIRED_CLAIM_NAMES;

        static {
                Set<String> stdClaimNames = new HashSet<>();
                stdClaimNames.add(ISS_CLAIM_NAME);
                stdClaimNames.add(SUB_CLAIM_NAME);
                stdClaimNames.add(IAT_CLAIM_NAME);
                stdClaimNames.add(EXP_CLAIM_NAME);
                stdClaimNames.add(JWKS_CLAIM_NAME);
                stdClaimNames.add(AUD_CLAIM_NAME);
                stdClaimNames.add(TRUST_ANCHOR_CLAIM_NAME);
                stdClaimNames.add(AUTHORITY_HINTS_CLAIM_NAME);
                stdClaimNames.add(METADATA_CLAIM_NAME);
                stdClaimNames.add(CRIT_CLAIM_NAME);
                STD_CLAIM_NAMES = Collections.unmodifiableSet(stdClaimNames);

                Set<String> requiredClaimNames = new HashSet<>();
                requiredClaimNames.add(ISS_CLAIM_NAME);
                requiredClaimNames.add(SUB_CLAIM_NAME);
                requiredClaimNames.add(IAT_CLAIM_NAME);
                requiredClaimNames.add(EXP_CLAIM_NAME);
                requiredClaimNames.add(AUD_CLAIM_NAME);
                requiredClaimNames.add(TRUST_ANCHOR_CLAIM_NAME);
                requiredClaimNames.add(AUTHORITY_HINTS_CLAIM_NAME);
                requiredClaimNames.add(METADATA_CLAIM_NAME);
                REQUIRED_CLAIM_NAMES = Collections.unmodifiableSet(requiredClaimNames);
        }


        /**
         * Gets the names of the standard top-level claims.
         *
         * @return The names of the standard top-level claims (read-only set).
         */
        public static Set<String> getStandardClaimNames() {

                return STD_CLAIM_NAMES;
        }


        /**
         * Gets the names of the required top-level claims.
         *
         * @return The names of the required top-level claims (read-only set).
         */
        public static Set<String> getRequiredClaimNames() {

                return REQUIRED_CLAIM_NAMES;
        }


        /**
         * Creates a new explicit OpenID relying party registration claims set
         * with the minimum required claims.
         *
         * @param iss           The issuer. Must not be {@code null}.
         * @param sub           The subject. Also sets the audience claim. Must
         *                      not be {@code null}.
         * @param iat           The issue time. Must not be {@code null}.
         * @param exp           The expiration time. Must not be {@code null}.
         * @param trustAnchor   The trust anchor ID. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param rpInfo        The registered OpenID relying party
         *                      information. Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final Issuer iss,
                                                   final Subject sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchor,
                                                   final EntityID authorityHint,
                                                   final OIDCClientInformation rpInfo) {

                super(iss, sub, iat, exp);
                setAudience(new Audience(sub));
                setClaim(TRUST_ANCHOR_CLAIM_NAME, trustAnchor.getValue());
                setClaim(AUTHORITY_HINTS_CLAIM_NAME, Collections.singletonList(authorityHint.getValue()));

                JSONObject metadata = new JSONObject();
                metadata.put(EntityType.OPENID_RELYING_PARTY.getValue(), rpInfo.toJSONObject());
                setClaim(METADATA_CLAIM_NAME, metadata);
        }


        /**
         * Creates a new explicit OAuth 2.0 client registration claims set with
         * the minimum required claims.
         *
         * @param iss           The issuer. Must not be {@code null}.
         * @param sub           The subject. Also sets the audience claim. Must
         *                      not be {@code null}.
         * @param iat           The issue time. Must not be {@code null}.
         * @param exp           The expiration time. Must not be {@code null}.
         * @param trustAnchor   The trust anchor ID. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param clientInfo    The registered OAuth 2.0 client information.
         *                      Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final Issuer iss,
                                                   final Subject sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchor,
                                                   final EntityID authorityHint,
                                                   final ClientInformation clientInfo) {

                super(iss, sub, iat, exp);
                setAudience(new Audience(sub));
                setClaim(TRUST_ANCHOR_CLAIM_NAME, trustAnchor.getValue());
                setClaim(AUTHORITY_HINTS_CLAIM_NAME, Collections.singletonList(authorityHint.getValue()));

                JSONObject metadata = new JSONObject();
                metadata.put(EntityType.OAUTH_CLIENT.getValue(), clientInfo.toJSONObject());
                setClaim(METADATA_CLAIM_NAME, metadata);
        }


        /**
         * Creates a new explicit OpenID relying party registration claims set
         * with the minimum required claims.
         *
         * @param iss           The issuer. Must not be {@code null}.
         * @param sub           The subject. Also sets the audience claim. Must
         *                      not be {@code null}.
         * @param iat           The issue time. Must not be {@code null}.
         * @param exp           The expiration time. Must not be {@code null}.
         * @param trustAnchor   The trust anchor. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param rpInfo        The registered OpenID relying party
         *                      information. Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final EntityID iss,
                                                   final EntityID sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchor,
                                                   final EntityID authorityHint,
                                                   final OIDCClientInformation rpInfo) {

                this(iss.toIssuer(), sub.toSubject(), iat, exp, trustAnchor, authorityHint, rpInfo);
        }


        /**
         * Creates a new explicit OAuth 2.0 client registration claims set with
         * the minimum required claims.
         *
         * @param iss           The issuer. Must not be {@code null}.
         * @param sub           The subject. Also sets the audience claim. Must
         *                      not be {@code null}.
         * @param iat           The issue time. Must not be {@code null}.
         * @param exp           The expiration time. Must not be {@code null}.
         * @param trustAnchor   The trust anchor. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param clientInfo    The registered OAuth 2.0 client information.
         *                      Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final EntityID iss,
                                                   final EntityID sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchor,
                                                   final EntityID authorityHint,
                                                   final ClientInformation clientInfo) {

                this(iss.toIssuer(), sub.toSubject(), iat, exp, trustAnchor, authorityHint, clientInfo);
        }


        /**
         * Creates a new explicit OpenID relying party / OAuth 2.0 client
         * registration claims set from the specified JWT claims set.
         *
         * @param jwtClaimsSet The JWT claims set. Must not be {@code null}.
         *
         * @throws ParseException If the JWT claims set doesn't represent a
         * 	                  valid explicit client registration claims
         * 	                  set.
         */
        public ExplicitClientRegistrationClaimsSet(final JWTClaimsSet jwtClaimsSet)
                throws ParseException {

                super(jwtClaimsSet);
                validate();
        }


        @Override
        public void validate()
                throws ParseException {

                // iss, sub, iat, exp, metadata (general presence)
                super.validate();

                // jwks
                if (getClaim(JWKS_CLAIM_NAME) != null && getJWKSet() == null) {
                        throw new ParseException("Invalid " + JWKS_CLAIM_NAME);
                }

                // aud
                List<Audience> audList = getAudience();
                if (CollectionUtils.isEmpty(audList)) {
                        throw new ParseException("Missing or invalid " + ExplicitClientRegistrationClaimsSet.AUD_CLAIM_NAME);
                }
                if (audList.size() != 1) {
                        throw new ParseException("The " + AUD_CLAIM_NAME + " contains more than one entity ID");
                }
                if (! audList.get(0).getValue().equals(getSubject().getValue())) {
                        throw new ParseException("The " + AUD_CLAIM_NAME + " does not match the " + SUB_CLAIM_NAME);
                }

                // trust_anchor
                if (getTrustAnchor() == null) {
                        throw new ParseException("Missing or invalid " + ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_CLAIM_NAME);
                }

                // authority_hints
                if (getAuthorityHint() == null) {
                        throw new ParseException("Missing or invalid " + AUTHORITY_HINTS_CLAIM_NAME);
                }

                // metadata for RP or OAuth 2.0 client
                if (getRPInformation() == null && getClientInformation() == null) {
                        throw new ParseException("Missing client registration metadata");
                }

                if (getRPInformation() != null && getClientInformation() != null) {
                        throw new ParseException("Both OpenID relying party and OAuth 2.0 client metadata present");
                }

                // crit
                if (getClaim(CRIT_CLAIM_NAME) != null && getCriticalExtensionClaims() == null) {
                        throw new ParseException("Invalid " + CRIT_CLAIM_NAME);
                }
        }


        /**
         * Gets the entity public JWK set. Corresponds to the {@code jwks}
         * claim.
         *
         * @return The entity public JWK set, {@code null} if not specified.
         */
        public JWKSet getJWKSet() {

                JSONObject jwkSetJSONObject = getJSONObjectClaim(JWKS_CLAIM_NAME);
                if (jwkSetJSONObject == null) {
                        return null;
                }
                try {
                        return JWKSet.parse(jwkSetJSONObject);
                } catch (java.text.ParseException e) {
                        return null;
                }
        }


        /**
         * Sets the entity public JWK set. Corresponds to the {@code jwks}
         * claim.
         *
         * @param jwks The entity public JWK set, {@code null} if not
         *             specified.
         */
        public void setJWKSet(final JWKSet jwks) {

                if (jwks != null) {
                        // Prevent leaking of private JWK material
                        setClaim(JWKS_CLAIM_NAME, new JSONObject(jwks.toJSONObject(true)));
                } else {
                        setClaim(JWKS_CLAIM_NAME, null);
                }
        }


        /**
         * Gets the trust anchor used in the explicit client registration.
         * Corresponds to the {@code trust_anchor} claim.
         *
         * @return The trust anchor, {@code null} if not specified.
         */
        public EntityID getTrustAnchor() {

                String value = getStringClaim(TRUST_ANCHOR_CLAIM_NAME);
                try {
                        return EntityID.parse(value);
                } catch (ParseException e) {
                        return null;
                }
        }


        /**
         * Gets the single authority hint used in the explicit client
         * registration. Corresponds to the {@code authority_hints} claim.
         *
         * @return The authority hint, {@code null} if parsing failed.
         */
        public EntityID getAuthorityHint() {

                List<String> stringListClaim = getStringListClaim(AUTHORITY_HINTS_CLAIM_NAME);
                if (CollectionUtils.isEmpty(stringListClaim)) {
                        return null;
                }
                if (stringListClaim.size() != 1) {
                        return null;
                }
                try {
                        return EntityID.parse(stringListClaim.get(0));
                } catch (ParseException e) {
                        return null;
                }
        }


        /**
         * Gets the OpenID relying party information (metadata together with
         * {@code client_id} and potentially other parameters) if present for
         * this entity. Corresponds to the
         * {@code metadata.openid_relying_party} claim.
         *
         * @return The OpenID relying party information, {@code null} if not
         *         specified or if parsing failed.
         */
        public OIDCClientInformation getRPInformation() {

                JSONObject o = getMetadata(EntityType.OPENID_RELYING_PARTY);
                if (o == null) {
                        return null;
                }

                try {
                        return OIDCClientInformation.parse(o);
                } catch (ParseException e) {
                        return null;
                }
        }


        /**
         * Gets the OAuth 2.0 client information (metadata together with
         * {@code client_id} and potentially other parameters) if present for
         * this entity. Corresponds to the {@code metadata.oauth_client} claim.
         *
         * @return The OAuth 2.0 client information, {@code null} if not
         *         specified or if parsing failed.
         */
        public ClientInformation getClientInformation() {

                JSONObject o = getMetadata(EntityType.OAUTH_CLIENT);
                if (o == null) {
                        return null;
                }

                try {
                        return ClientInformation.parse(o);
                } catch (ParseException e) {
                        return null;
                }
        }


        /**
         * Gets the names of the critical extension claims. Corresponds to the
         * {@code crit} claim.
         *
         * @return The names of the critical extension claims, {@code null} if
         *         none or if parsing failed.
         */
        public Set<String> getCriticalExtensionClaims() {

                return getStringSetClaim(CRIT_CLAIM_NAME);
        }


        /**
         * Sets the names of the critical extension claims. Corresponds to the
         * {@code crit} claim.
         *
         * @param claimNames The names of the critical extension claims,
         *                   {@code null} if not none.
         */
        public void setCriticalExtensionClaims(final Set<String> claimNames) {

                // Empty JSON array [] prohibited
                if (CollectionUtils.isNotEmpty(claimNames)) {
                        setClaim(CRIT_CLAIM_NAME, new LinkedList<>(claimNames));
                } else {
                        setClaim(CRIT_CLAIM_NAME, null);
                }
        }
}
