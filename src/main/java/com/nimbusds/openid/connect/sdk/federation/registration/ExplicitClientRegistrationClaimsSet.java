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

package com.nimbusds.openid.connect.sdk.federation.registration;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.client.ClientInformation;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityStatementClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.utils.ClaimsSetValidator;
import com.nimbusds.openid.connect.sdk.federation.utils.JWTUtils;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONObject;

import java.util.*;


/**
 * Explicit client registration claims set.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
public class ExplicitClientRegistrationClaimsSet extends EntityStatementClaimsSet {


        /**
         * Explicit client registration claims set verifier.
         *
         * <p>Verifies:
         *
         * <ul>
         *     <li>The presence of the required claims.
         *     <li>The current time is within the "iat" and "exp" window.
         * </ul>
         */
        @Immutable
        public static class Verifier extends DefaultJWTClaimsVerifier {


                /**
                 * Creates a new explicit client registration claims set
                 * verifier.
                 */
                public Verifier() {
                        super(null, ExplicitClientRegistrationClaimsSet.getRequiredClaimNames());
                }


                @Override
                public void verify(final JWTClaimsSet claimsSet, final SecurityContext context)
                        throws BadJWTException {

                        super.verify(claimsSet, context);
                        JWTUtils.ensureIssueTimeIsBeforeCurrentTime(claimsSet, getMaxClockSkew());
                }
        }


        /**
         * The trust anchor used in an explicit client registration.
         */
        public static final String TRUST_ANCHOR_ID_CLAIM_NAME = "trust_anchor_id";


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
                stdClaimNames.add(TRUST_ANCHOR_ID_CLAIM_NAME);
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
                requiredClaimNames.add(TRUST_ANCHOR_ID_CLAIM_NAME);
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
         * @param trustAnchorID The trust anchor ID. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param rpInfo        The registered OpenID relying party
         *                      information. Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final Issuer iss,
                                                   final Subject sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchorID,
                                                   final EntityID authorityHint,
                                                   final OIDCClientInformation rpInfo) {

                this(
                        new EntityID(iss.getValue()),
                        new EntityID(sub.getValue()),
                        iat,
                        exp,
                        trustAnchorID,
                        authorityHint,
                        rpInfo
                );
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
         * @param trustAnchorID The trust anchor ID. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param clientInfo    The registered OAuth 2.0 client information.
         *                      Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final Issuer iss,
                                                   final Subject sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchorID,
                                                   final EntityID authorityHint,
                                                   final ClientInformation clientInfo) {

                this(
                        new EntityID(iss.getValue()),
                        new EntityID(sub.getValue()),
                        iat,
                        exp,
                        trustAnchorID,
                        authorityHint,
                        clientInfo
                );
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
         * @param trustAnchorID The trust anchor ID. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param rpInfo        The registered OpenID relying party
         *                      information. Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final EntityID iss,
                                                   final EntityID sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchorID,
                                                   final EntityID authorityHint,
                                                   final OIDCClientInformation rpInfo) {

                super(iss, sub, iat, exp, null);
                setAudience(new Audience(sub));
                setClaim(TRUST_ANCHOR_ID_CLAIM_NAME, trustAnchorID.getValue());
                setAuthorityHints(Collections.singletonList(authorityHint));
                setMetadata(EntityType.OPENID_RELYING_PARTY, rpInfo.toJSONObject());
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
         * @param trustAnchorID The trust anchor ID. Must not be {@code null}.
         * @param authorityHint The authority hint. Must not be {@code null}.
         * @param clientInfo    The registered OAuth 2.0 client information.
         *                      Must not be {@code null}.
         */
        public ExplicitClientRegistrationClaimsSet(final EntityID iss,
                                                   final EntityID sub,
                                                   final Date iat,
                                                   final Date exp,
                                                   final EntityID trustAnchorID,
                                                   final EntityID authorityHint,
                                                   final ClientInformation clientInfo) {

                super(iss, sub, iat, exp, null);
                setAudience(new Audience(sub));
                setClaim(TRUST_ANCHOR_ID_CLAIM_NAME, trustAnchorID.getValue());
                setAuthorityHints(Collections.singletonList(authorityHint));
                setMetadata(EntityType.OAUTH_CLIENT, clientInfo.toJSONObject());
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

                // iss, sub, iat, exp
                ClaimsSetValidator.validate(this);

                // aud
                if (CollectionUtils.isEmpty(getAudience())) {
                        throw new ParseException("Missing or invalid " + ExplicitClientRegistrationClaimsSet.AUD_CLAIM_NAME);
                }

                // trust_anchor_id
                if (getTrustAnchorID() == null) {
                        throw new ParseException("Missing or invalid " + ExplicitClientRegistrationClaimsSet.TRUST_ANCHOR_ID_CLAIM_NAME);
                }

                // authority_hints
                List<EntityID> authorityHints = getAuthorityHints();
                if (CollectionUtils.isEmpty(authorityHints)) {
                        throw new ParseException("Missing or invalid " + ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME);
                }
                if (authorityHints.size() != 1) {
                        throw new ParseException("The " + ExplicitClientRegistrationClaimsSet.AUTHORITY_HINTS_CLAIM_NAME + " must contain exactly one entity ID");
                }

                // metadata for RP or OAuth 2.0 client
                if (getRPInformation() == null && getClientInformation() == null) {
                        throw new ParseException("Missing client registration metadata");
                }
        }


        /**
         * Gets the trust anchor used in the explicit client registration.
         * Corresponds to the {@code trust_anchor_id} claim.
         *
         * @return The trust anchor ID, {@code null} if not specified.
         */
        public EntityID getTrustAnchorID() {

                String value = getStringClaim(TRUST_ANCHOR_ID_CLAIM_NAME);

                try {
                        return EntityID.parse(value);
                } catch (ParseException e) {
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
         * Gets the OpenID relying party information (metadata plus {@code
         * client_id} and potentially other client information fields) if
         * present for this entity. Corresponds to the
         * {@code metadata.openid_relying_party} claim.
         *
         * @return The RP information, {@code null} if not specified or if
         *         parsing failed.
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
         * Gets the OAuth 2.0 client information (metadata plus {@code
         * client_id} and potentially other client information fields) if
         * present for this entity. Corresponds to the
         * {@code metadata.oauth_client} claim.
         *
         * @return The client information, {@code null} if not specified or if
         *         parsing failed.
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
}
