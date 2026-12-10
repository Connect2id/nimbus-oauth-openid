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

package com.nimbusds.openid.federation.sdk.trust;

import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.ListUtils;
import com.nimbusds.openid.federation.sdk.entities.*;
import com.nimbusds.openid.federation.sdk.policy.PolicyViolationException;
import com.nimbusds.openid.federation.sdk.policy.constraints.Constraints;
import com.nimbusds.openid.federation.sdk.policy.constraints.NamingConstraints;
import com.nimbusds.openid.federation.sdk.policy.metadata.MetadataPolicy;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorName;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.OperatorSchema;
import com.nimbusds.openid.federation.sdk.policy.metadata.operators.standard.StandardOperators;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONObject;

import java.util.*;
import java.util.concurrent.atomic.AtomicReference;


/**
 * Trust chain.
 * <p>
 * Related specifications:
 * <ul>
 * <li>OpenID Federation 1.0, section 4.
 * </ul>
 */
@Immutable
public final class TrustChain {


        /**
         * The content type ({@code application/trust-chain+json}).
         */
        public static final ContentType CONTENT_TYPE = new ContentType("application", "trust-chain+json");


        /**
         * The entity configuration of the trust chain subject.
         */
        private final EntityConfiguration subjectEC;


        /**
         * The subordinate statements, starting from the statement about the trust chain subject.
         * Contains at least one subordinate statement.
         */
        private final List<SubordinateStatement> sss;


        /**
         * The entity configuration of the trust anchor, {@code null} if not specified.
         */
        private final EntityConfiguration trustAnchorEC;


        /**
         * Caches the resolved expiration time for this trust chain.
         */
        private Date exp;


        /**
         * Creates a new trust chain without the entity configuration of the trust anchor. Validates
         * the subject - issuer chain and applies any constraints specified by intermediates.
         * Signatures are not verified.
         *
         * @param subjectEC The entity configuration of the trust chain subject. Must not be
         *                  {@code null}.
         * @param sss       The subordinate statements, starting from the statement about the trust
         *                  chain subject. Must contain at least one subordinate statement.
         *
         * @throws InvalidTrustChainException If the trust chain is illegal.
         */
        public TrustChain(final EntityConfiguration subjectEC,
                          final List<SubordinateStatement> sss)
                throws InvalidTrustChainException {
                this(subjectEC, sss, null);
        }


        /**
         * Creates a new trust chain. Validates the subject - issuer chain and applies any
         * constraints specified by the trust anchor and intermediates. Signatures are not
         * verified.
         *
         * @param subjectEC     The entity configuration of the trust chain subject. Must not be
         *                      {@code null}.
         * @param sss           The subordinate statements, starting from the statement about the
         *                      trust chain subject. Must contain at least one subordinate
         *                      statement.
         * @param trustAnchorEC The entity configuration of the trust anchor, {@code null} if not
         *                      specified.
         *
         * @throws InvalidTrustChainException If the trust chain is illegal.
         */
        public TrustChain(final EntityConfiguration subjectEC,
                          final List<SubordinateStatement> sss,
                          final EntityConfiguration trustAnchorEC)
                throws InvalidTrustChainException {

                this.subjectEC = Objects.requireNonNull(subjectEC);

                // subordinate statements check
                if (CollectionUtils.isEmpty(sss)) {
                        throw invalidTrustChainException("There must be at least one subordinate statement");
                }
                CollectionUtils.ensureNonNullItems(sss);
                this.sss = Collections.unmodifiableList(sss);

                // the TA EC may be omitted in trust chain representations
                this.trustAnchorEC = trustAnchorEC;

                if (trustAnchorEC != null && trustAnchorEC.getClaimsSet().getJWKSet() == null) {
                        throw invalidTrustChainException(
                                "Invalid trust anchor entity configuration: Entity configuration claims set does not contain a JWK set");
                }

                if (!hasValidIssuerSubjectChain(subjectEC, sss, trustAnchorEC)) {
                        throw invalidTrustChainException("Broken subject - issuer chain");
                }

                // Check the constraints

                // constraints.max_path_length — Intermediate Entities between the
                // statement issuer and the trust chain subject. The list walks from the
                // immediate superior toward the trust anchor, so the counter starts at
                // zero and increases at every hop.
                int currentLength = 0;
                for (SubordinateStatement ss: sss) {
                        Constraints constraints = ss.getClaimsSet().getConstraints();
                        if (constraints != null && !constraints.isPermitted(currentLength)) {
                                throw invalidTrustChainException("Violated max_path_length constraint");
                        }
                        currentLength++;
                }

                // constraints.naming_constraints
                List<EntityID> subjectEntityIDs = new LinkedList<>();
                for (SubordinateStatement ss: sss) {
                        // Collect the entity IDs, starting from the trust chain subject
                        subjectEntityIDs.add(ss.getClaimsSet().getSubjectEntityID());
                        Constraints constraints = ss.getClaimsSet().getConstraints();
                        if (constraints == null) {
                                continue;
                        }
                        NamingConstraints namingConstraints = constraints.getNamingConstraints();
                        // Make sure the current collected subordinate entity ID names are permitted
                        for (EntityID entityID: subjectEntityIDs) {
                                if (!namingConstraints.isPermitted(entityID)) {
                                        throw invalidTrustChainException("Violated naming_constraints constraint");
                                }
                        }
                }

                // constraints.allowed_entity_types
                Set<EntityType> subjectEntityTypes = subjectEC.getClaimsSet().getEntityTypes();
                for (SubordinateStatement ss: sss) {
                        Constraints constraints = ss.getClaimsSet().getConstraints();
                        if (constraints == null) {
                                continue;
                        }
                        if (!constraints.getAllowedEntityTypes().areAllowed(subjectEntityTypes)) {
                                throw invalidTrustChainException("Violated allowed_entity_types constraint");
                        }
                }
        }


        private static InvalidTrustChainException invalidTrustChainException(final String message) {
                return invalidTrustChainException(message, null);
        }


        private static InvalidTrustChainException invalidTrustChainException(final String message,
                                                                             final Throwable cause) {
                return new InvalidTrustChainException("Illegal trust chain: " + message, cause);
        }


        private static boolean hasValidIssuerSubjectChain(final EntityConfiguration subjectEC,
                                                          final List<SubordinateStatement> sss,
                                                          final EntityConfiguration trustAnchorEC) {

                Subject nextExpectedSubject = subjectEC.getClaimsSet().getSubject();

                for (SubordinateStatement ss: sss) {
                        if (!nextExpectedSubject.equals(ss.getClaimsSet().getSubject())) {
                                return false; // chain breaks
                        }
                        nextExpectedSubject = new Subject(ss.getClaimsSet().getIssuer().getValue());
                }

                if (trustAnchorEC == null) {
                        // TA EC not specified
                        return true;
                }

                // The last issuer in the SS chain is the trust anchor
                SubordinateStatement lastSS = sss.get(sss.size() - 1);
                return lastSS.getClaimsSet().getIssuer().equals(trustAnchorEC.getClaimsSet().getIssuer());
        }


        /**
         * Returns the entity configuration of the trust chain subject.
         *
         * @return The entity configuration of the trust chain subject.
         */
        public EntityConfiguration getSubjectEntityConfiguration() {
                return subjectEC;
        }


        /**
         * Returns the subordinate statements.
         *
         * @return The subordinate statements, starting from the statement about the trust chain
         * subject. Contains at least one subordinate statement.
         */
        public List<SubordinateStatement> getSubordinateStatements() {
                return sss;
        }


        /**
         * Returns the entity configuration of the trust anchor.
         *
         * @return The entity configuration of the trust anchor, {@code null} if not specified.
         */
        public EntityConfiguration getTrustAnchorConfiguration() {
                return trustAnchorEC;
        }


        /**
         * Returns the entity ID of the trust anchor.
         *
         * @return The entity ID of the trust anchor.
         */
        public EntityID getTrustAnchorEntityID() {

                // Return the "iss" of the last subordinate statement
                return getSubordinateStatements()
                        .get(getSubordinateStatements().size() - 1)
                        .getClaimsSet()
                        .getIssuerEntityID();
        }


        /**
         * Returns the length of this trust chain. A minimal trust chain with a single subordinate
         * statement has a length of one.
         *
         * @return The trust chain length, with a minimal length of one.
         */
        public int length() {

                return getSubordinateStatements().size();
        }


        /**
         * Resolves the metadata policy for the specified entity type.
         *
         * @param type The entity type, such as {@code openid_relying_party}. Must not be
         *             {@code null}.
         *
         * @return The resolved metadata policy, empty if no policies are found.
         *
         * @throws PolicyViolationException On a policy violation exception.
         */
        public MetadataPolicy resolveMetadataPolicy(final EntityType type)
                throws PolicyViolationException {

                return resolveMetadataPolicy(type, StandardOperators.INSTANCE);
        }


        /**
         * Resolves the metadata policy for the specified entity type.
         *
         * @param type           The entity type, such as {@code openid_relying_party}. Must not be
         *                       {@code null}.
         * @param operatorSchema The policy operator schema. Must not be {@code null}.
         *
         * @return The resolved metadata policy, empty if no policies are found.
         *
         * @throws PolicyViolationException On a policy violation exception.
         */
        public MetadataPolicy resolveMetadataPolicy(final EntityType type,
                                                    final OperatorSchema operatorSchema)
                throws PolicyViolationException {

                List<MetadataPolicy> orderedSuperiorFirst = new LinkedList<>();

                for (SubordinateStatement ss: getSubordinateStatements()) {
                        MetadataPolicy metadataPolicy = ss.getClaimsSet().getMetadataPolicy(type, operatorSchema);
                        if (metadataPolicy == null) {
                                continue;
                        }
                        // Add as first
                        orderedSuperiorFirst.add(0, metadataPolicy);
                }

                if (orderedSuperiorFirst.isEmpty()) {
                        // No policies found
                        return new MetadataPolicy();
                }

                // Check for unsupported operators marked as critical
                Set<OperatorName> collectedCriticalOperators = getCriticalMetadataPolicyExtensions();
                Set<OperatorName> supportedOperators = new HashSet<>(operatorSchema.processingOrder());
                Set<OperatorName> unsupportedCriticalOperators = new HashSet<>(collectedCriticalOperators);
                unsupportedCriticalOperators.removeAll(supportedOperators);

                for (MetadataPolicy current: orderedSuperiorFirst) {
                        if (current.containsAny(unsupportedCriticalOperators)) {
                                throw new PolicyViolationException(
                                        "Metadata policy with unsupported metadata_policy_crit operator");
                        }
                }

                Iterator<MetadataPolicy> it = orderedSuperiorFirst.iterator();
                MetadataPolicy current = it.next();

                while (it.hasNext()) {
                        MetadataPolicy subordinatePolicy = it.next();
                        current = current.mergeSubordinate(subordinatePolicy);
                }

                return current;
        }


        /**
         * Returns the names of the critical metadata policy operators from all subordinate
         * statements in the trust chain.
         *
         * @return The names of the critical metadata policy operators from all subordinate
         * statements, as an unmodifiable set, empty set if none.
         *
         * @see SubordinateStatementClaimsSet#getCriticalMetadataPolicyExtensions()
         */
        public Set<OperatorName> getCriticalMetadataPolicyExtensions() {
                Set<OperatorName> collectedCrit = new HashSet<>();
                for (SubordinateStatement ss: sss) {
                        if (ss.getClaimsSet().getCriticalMetadataPolicyExtensions() != null) {
                                collectedCrit.addAll(ss.getClaimsSet().getCriticalMetadataPolicyExtensions());
                        }
                }
                return Collections.unmodifiableSet(collectedCrit);
        }


        /**
         * Resolves the metadata for the specified entity type. Uses the
         * {@link StandardOperators#INSTANCE standard policy operators schema}.
         *
         * @param entityType The entity type. Must not be {@code null}.
         *
         * @return The resolved metadata, {@code null} if no metadata is available.
         *
         * @throws PolicyViolationException On a policy violation exception.
         */
        public JSONObject resolveMetadata(final EntityType entityType)
                throws PolicyViolationException {

                return resolveMetadata(entityType, StandardOperators.INSTANCE);
        }


        /**
         * Resolves the metadata for the specified entity type.
         *
         * @param entityType     The entity type. Must not be {@code null}.
         * @param operatorSchema The policy operator schema. Must not be {@code null}.
         *
         * @return The resolved metadata, {@code null} if no metadata is available.
         *
         * @throws PolicyViolationException On a policy violation exception.
         */
        public JSONObject resolveMetadata(final EntityType entityType,
                                          final OperatorSchema operatorSchema)
                throws PolicyViolationException {

                JSONObject ecMetadata = subjectEC.getClaimsSet().getMetadata(entityType);

                if (ecMetadata == null) {
                        // No EC metadata for the requested entity type
                        return null;
                }

                MetadataPolicy metadataPolicy = resolveMetadataPolicy(entityType, operatorSchema);
                SubordinateStatement immediateSuperiorSS = sss.get(0);

                JSONObject immediateSuperiorMetadata = immediateSuperiorSS.getClaimsSet().getMetadata(entityType);

                JSONObject mergedMetadata = new JSONObject();
                mergedMetadata.putAll(ecMetadata);
                if (immediateSuperiorMetadata != null) {
                        mergedMetadata.putAll(immediateSuperiorMetadata);
                }

                return metadataPolicy.applyTo(mergedMetadata);
        }


        /**
         * Returns an iterator starting from the entity configuration of the trust chain subject
         * (typically a leaf) and continuing with the chained subordinate statements. If the entity
         * configuration of the trust anchor is available, it's the last entity statement.
         *
         * @return The iterator.
         */
        public Iterator<EntityStatement> iteratorFromSubject() {

                // Init
                final AtomicReference<EntityStatement> next = new AtomicReference<>(subjectEC);
                final Iterator<SubordinateStatement> ssIterator = sss.iterator();

                return new Iterator<EntityStatement>() {
                        @Override
                        public boolean hasNext() {
                                return next.get() != null;
                        }


                        @Override
                        public EntityStatement next() {
                                EntityStatement toReturn = next.get();
                                if (toReturn == null) {
                                        return null; // reached end on last iteration
                                }

                                // Prepare the entity statement to return on the next iteration
                                if (toReturn.equals(subjectEC)) {
                                        // Return first superior
                                        next.set(ssIterator.next());
                                } else if (ssIterator.hasNext()) {
                                        // Return next subordinate statement
                                        next.set(ssIterator.next());
                                } else {
                                        // No more subordinate statements left
                                        if (toReturn.equals(trustAnchorEC)) {
                                                // Finished
                                                next.set(null);
                                        } else {
                                                // Return optional TA EC
                                                next.set(trustAnchorEC);
                                        }
                                }

                                return toReturn;
                        }


                        @Override
                        public void remove() {
                                throw new UnsupportedOperationException();
                        }
                };
        }


        /**
         * Resolves the expiration time for this trust chain. Equals the nearest expiration in time
         * when all entity statements in the trust chain are considered.
         *
         * @return The expiration time for this trust chain.
         */
        public Date resolveExpirationTime() {

                if (exp != null) {
                        // Date is mutable, return a copy
                        return new Date(exp.getTime());
                }

                Iterator<EntityStatement> it = iteratorFromSubject();

                Date nearestExp = null;

                while (it.hasNext()) {

                        Date stmtExp = it.next().getClaimsSet().getExpirationTime();

                        if (nearestExp == null) {
                                nearestExp = stmtExp; // on first iteration
                        } else if (stmtExp.before(nearestExp)) {
                                nearestExp = stmtExp; // replace nearest
                        }
                }

                exp = nearestExp;
                // Date is mutable, return a copy
                if (exp == null) {
                        // Should never happen
                        return new Date(0);
                }
                return new Date(exp.getTime());
        }


        /**
         * Returns {@code true} if this trust chain is expired.
         *
         * @param now The current time. Must not be {@code null}.
         *
         * @return {@code true} if this trust chain is expired, else {@code false}.
         */
        public boolean isExpired(final Date now) {

                return resolveExpirationTime().before(now);
        }


        /**
         * Returns {@code true} if all entity statements in this trust chain are within their
         * validity window.
         *
         * @param now The current time. Must not be {@code null}.
         *
         * @return {@code true} if all entity statements are within their validity window, else
         * {@code false}.
         */
        public boolean isWithinValidityWindow(final Date now) {

                Iterator<EntityStatement> it = iteratorFromSubject();

                while (it.hasNext()) {
                        if (!it.next().getClaimsSet().isWithinValidityWindow(now)) {
                                return false;
                        }
                }

                return true;
        }


        /**
         * Verifies the signatures in this trust chain.
         *
         * @param trustAnchorJWKSet The trust anchor JWK set. Must not be {@code null}.
         * @param permittedJWSAlgs  The permitted JWS algorithms. Must not be {@code null}.
         *
         * @throws InvalidTrustChainException If a signature is invalid.
         * @throws JOSEException              On an internal JOSE exception.
         */
        public void verifySignatures(final JWKSet trustAnchorJWKSet,
                                     final List<JWSAlgorithm> permittedJWSAlgs)
                throws InvalidTrustChainException, JOSEException {

                Objects.requireNonNull(trustAnchorJWKSet);
                Objects.requireNonNull(permittedJWSAlgs);

                JWKSet subjectJWKSet = subjectEC.getClaimsSet().getJWKSet();
                if (subjectJWKSet == null) {
                        throw invalidTrustChainException(
                                "Invalid subject entity configuration: Entity configuration claims set does not contain a JWK set",
                                null);
                }

                Base64URL signingJWKThumbprint;
                try {
                        signingJWKThumbprint = subjectEC.verifySignature(subjectJWKSet, permittedJWSAlgs);
                } catch (BadJOSEException e) {
                        throw invalidTrustChainException("Invalid subject entity configuration: " + e.getMessage(), e);
                }

                for (int i = 0; i < sss.size(); i++) {

                        SubordinateStatement stmt = sss.get(i);

                        JWKSet verificationJWKSet;
                        if (i + 1 == sss.size()) {
                                verificationJWKSet = trustAnchorJWKSet;
                        } else {
                                verificationJWKSet = sss.get(i + 1).getClaimsSet().getJWKSet();
                        }

                        // Check that the signing JWK is registered with the superior
                        if (!hasJWKWithThumbprint(stmt.getClaimsSet().getJWKSet(), signingJWKThumbprint)) {
                                throw invalidTrustChainException("Signing JWK with thumbprint " + signingJWKThumbprint
                                                                         + " not found in subordinate statement issued by "
                                                                         + stmt.getClaimsSet().getIssuerEntityID());
                        }

                        try {
                                signingJWKThumbprint = stmt.verifySignature(verificationJWKSet, permittedJWSAlgs);
                        } catch (BadJOSEException e) {
                                throw invalidTrustChainException("Invalid subordinate statement from "
                                                                         + stmt.getClaimsSet().getIssuer() + ": " + e.getMessage(), e);
                        }
                }

                if (trustAnchorEC != null) {

                        if (!hasJWKWithThumbprint(trustAnchorEC.getClaimsSet().getJWKSet(), signingJWKThumbprint)) {
                                throw invalidTrustChainException("Signing JWK with thumbprint " + signingJWKThumbprint
                                                                         + " not found in trust anchor entity configuration");
                        }

                        try {
                                trustAnchorEC.verifySignature(trustAnchorEC.getClaimsSet().getJWKSet(), permittedJWSAlgs);
                        } catch (BadJOSEException e) {
                                throw invalidTrustChainException(
                                        "Invalid trust anchor entity configuration: " + e.getMessage(), e);
                        }
                }
        }


        private static boolean hasJWKWithThumbprint(final JWKSet jwkSet, final Base64URL thumbprint)
                throws JOSEException {

                if (jwkSet == null) {
                        return false;
                }

                for (JWK jwk: jwkSet.getKeys()) {
                        if (thumbprint.equals(jwk.computeThumbprint())) {
                                return true;
                        }
                }

                return false;
        }


        /**
         * Returns a JWT list representation of this trust chain.
         *
         * @return The JWT list.
         */
        public List<SignedJWT> toJWTs() {

                List<SignedJWT> out = new LinkedList<>();
                out.add(subjectEC.getSignedJWT());
                for (EntityStatement s: sss) {
                        out.add(s.getSignedJWT());
                }
                if (trustAnchorEC != null) {
                        out.add(trustAnchorEC.getSignedJWT());
                }
                return out;
        }


        /**
         * Returns a serialised JWT list representation of this trust chain.
         *
         * @return The serialised JWT list.
         */
        public List<String> toSerializedJWTs() {

                List<String> out = new LinkedList<>();
                for (SignedJWT jwt: toJWTs()) {
                        out.add(jwt.serialize());
                }
                return out;
        }


        @Override
        public boolean equals(final Object obj) {

                if (this == obj) {
                        return true;
                }

                if (obj == null || getClass() != obj.getClass()) {
                        return false;
                }

                TrustChain that = (TrustChain)obj;
                return Objects.equals(subjectEC, that.subjectEC)
                        && Objects.equals(sss, that.sss)
                        && Objects.equals(trustAnchorEC, that.trustAnchorEC);
        }


        @Override
        public int hashCode() {

                return Objects.hash(subjectEC, sss, trustAnchorEC);
        }


        /**
         * Parses a trust chain from the specified JWT list.
         *
         * @param statementJWTs The JWT list. Must not be {@code null}.
         *
         * @return The trust chain.
         *
         * @throws ParseException             If parsing failed.
         * @throws InvalidTrustChainException If the trust chain is illegal.
         */
        public static TrustChain parse(final List<SignedJWT> statementJWTs)
                throws ParseException, InvalidTrustChainException {

                List<SignedJWT> jwts = ListUtils.removeNullItems(statementJWTs);

                EntityConfiguration subEC;
                List<SubordinateStatement> ss = new LinkedList<>();
                EntityConfiguration trustAnchorEC = null;
                try {
                        if (jwts.size() < 2) {
                                throw new ParseException("There must be at least 2 statement JWTs");
                        }

                        try {
                                subEC = EntityConfiguration.parse(jwts.get(0));
                        } catch (ParseException e) {
                                throw new ParseException(e.getMessage(), e);
                        }

                        for (int i = 1; i < jwts.size(); i++) {
                                EntityStatement stmt = EntityStatement.parse(jwts.get(i));
                                if (i == jwts.size() - 1 && stmt instanceof EntityConfiguration) {
                                        // Last entity statement is optional TA config
                                        trustAnchorEC = (EntityConfiguration)stmt;
                                } else {
                                        ss.add((SubordinateStatement)stmt);
                                }
                        }
                } catch (ParseException e) {
                        throw new ParseException("Illegal trust chain: " + e.getMessage(), e);
                }

                return new TrustChain(subEC, ss, trustAnchorEC);
        }


        /**
         * Parses a trust chain from the specified serialised JWT list.
         *
         * @param statementJWTs The serialised JWT list. Must not be {@code null}.
         *
         * @return The trust chain.
         *
         * @throws ParseException             If parsing failed.
         * @throws InvalidTrustChainException If the trust chain is illegal.
         */
        public static TrustChain parseSerialized(final List<String> statementJWTs)
                throws ParseException, InvalidTrustChainException {

                List<SignedJWT> jwtList = new LinkedList<>();

                for (String s: ListUtils.removeNullItems(statementJWTs)) {
                        try {
                                jwtList.add(SignedJWT.parse(s));
                        } catch (java.text.ParseException e) {
                                throw new ParseException("Invalid JWT in trust chain: " + e.getMessage(), e);
                        }
                }

                return parse(jwtList);
        }
}
