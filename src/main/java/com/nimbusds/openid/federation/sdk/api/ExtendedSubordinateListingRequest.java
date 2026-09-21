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

package com.nimbusds.openid.federation.sdk.api;


import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import com.nimbusds.oauth2.sdk.util.URIUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import com.nimbusds.openid.federation.sdk.utils.RequestAuthenticationUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.util.*;


/**
 * Extended subordinate listing request. Accepts all parameters of the
 * {@link SubordinateListingRequest} in addition to pagination, audit timestamp
 * and selected claim parameters.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation Extended Subordinate Listing 1.0, section 3.2.
 *     <li>OpenID Federation 1.0, section 8.2.1.
 * </ul>
 */
@Immutable
public class ExtendedSubordinateListingRequest extends FederationAPIRequest {


        /**
         * Optional filter of the entity types.
         */
        private final Set<EntityType> entityTypes;


        /**
         * {@code true} to include only entities with valid trust marks.
         */
        private final boolean trustMarked;


        /**
         * Optional filter of the trust mark types.
         */
        private final Set<TrustMarkType> trustMarkTypes;


        /**
         * {@code true} to include only intermediate entities.
         */
        private final boolean intermediate;


        /**
         * Optional opaque pagination pointer.
         */
        private final SubordinateListingPageToken from;


        /**
         * Optional requested maximum number of results.
         */
        private final Integer limit;


        /**
         * Optional lower bound on the subordinate statement update time.
         */
        private final Date updatedAfter;


        /**
         * Optional upper bound on the subordinate statement update time.
         */
        private final Date updatedBefore;


        /**
         * {@code true} to request the {@code registered} and {@code updated}
         * audit timestamps.
         */
        private final boolean auditTimestamps;


        /**
         * Optional additional claims to include for each returned entity.
         */
        private final List<String> claims;


        /**
         * Creates a new extended subordinate listing request. To set the
         * pagination, audit timestamp and selected claim parameters use the
         * {@link Builder}.
         *
         * @param endpoint The extended subordinate list endpoint. Must not be
         *                 {@code null}.
         */
        public ExtendedSubordinateListingRequest(final URI endpoint) {
                this(new Builder(endpoint));
        }


        /**
         * Creates a new extended subordinate listing request. To set the
         * pagination, audit timestamp and selected claim parameters use the
         * {@link Builder}.
         *
         * @param endpoint       The extended subordinate list endpoint. Must
         *                       not be {@code null}.
         * @param entityTypes    The entity types to include in the listing,
         *                       empty set or {@code null} for any.
         * @param trustMarked    {@code true} to include only entities with
         *                       valid trust marks.
         * @param trustMarkTypes The trust mark types to filter the entities,
         *                       empty set or {@code null} for any.
         * @param intermediate   {@code true} to include only intermediate
         *                       entities.
         */
        public ExtendedSubordinateListingRequest(final URI endpoint,
                                                 final Set<EntityType> entityTypes,
                                                 final boolean trustMarked,
                                                 final Set<TrustMarkType> trustMarkTypes,
                                                 final boolean intermediate) {

                this(endpoint, null, entityTypes, trustMarked, trustMarkTypes, intermediate);
        }


        /**
         * Creates a new extended subordinate listing request. To set the
         * pagination, audit timestamp and selected claim parameters use the
         * {@link Builder}.
         *
         * @param endpoint       The extended subordinate list endpoint. Must
         *                       not be {@code null}.
         * @param privateKeyJWT  Optional {@code private_key_jwt} authentication,
         *                       {@code null} if none.
         * @param entityTypes    The entity types to include in the listing,
         *                       empty set or {@code null} for any.
         * @param trustMarked    {@code true} to include only entities with
         *                       valid trust marks.
         * @param trustMarkTypes The trust mark types to filter the entities,
         *                       empty set or {@code null} for any.
         * @param intermediate   {@code true} to include only intermediate
         *                       entities.
         */
        public ExtendedSubordinateListingRequest(final URI endpoint,
                                                 final PrivateKeyJWT privateKeyJWT,
                                                 final Set<EntityType> entityTypes,
                                                 final boolean trustMarked,
                                                 final Set<TrustMarkType> trustMarkTypes,
                                                 final boolean intermediate) {

                this(new Builder(endpoint)
                        .privateKeyJWT(privateKeyJWT)
                        .entityTypes(entityTypes)
                        .trustMarkedOnly(trustMarked)
                        .trustMarkTypes(trustMarkTypes)
                        .intermediateEntitiesOnly(intermediate));
        }


        private ExtendedSubordinateListingRequest(final Builder builder) {

                super(builder.endpoint, builder.privateKeyJWT);
                this.entityTypes = builder.entityTypes != null ?
                        Collections.unmodifiableSet(builder.entityTypes) :
                        Collections.emptySet();
                this.trustMarked = builder.trustMarked;
                this.trustMarkTypes = builder.trustMarkTypes != null ?
                        Collections.unmodifiableSet(builder.trustMarkTypes) :
                        Collections.emptySet();
                this.intermediate = builder.intermediate;
                this.from = builder.from;
                this.limit = builder.limit;
                this.updatedAfter = builder.updatedAfter;
                this.updatedBefore = builder.updatedBefore;
                this.auditTimestamps = builder.auditTimestamps;
                this.claims = builder.claims != null ?
                        Collections.unmodifiableList(builder.claims) :
                        Collections.emptyList();
        }


        /**
         * Returns the entity types to include in the listing.
         *
         * @return The entity types, empty set for any.
         */
        public Set<EntityType> getEntityTypes() {
                return entityTypes;
        }


        /**
         * Returns {@code true} to include only entities with valid trust marks.
         *
         * @return {@code true} to include only entities with valid trust marks.
         */
        public boolean trustMarkedOnly() {
                return trustMarked;
        }


        /**
         * Returns the trust mark types to filter the entities.
         *
         * @return The trust mark types, empty set for any.
         */
        public Set<TrustMarkType> getTrustMarkTypes() {
                return trustMarkTypes;
        }


        /**
         * Returns {@code true} to include only intermediate entities.
         *
         * @return {@code true} to include only intermediate entities.
         */
        public boolean intermediateEntitiesOnly() {
                return intermediate;
        }


        /**
         * Returns the opaque pagination pointer.
         *
         * @return The pagination pointer, {@code null} if none.
         */
        public SubordinateListingPageToken getFrom() {
                return from;
        }


        /**
         * Returns the requested maximum number of results.
         *
         * @return The limit, {@code null} if none.
         */
        public Integer getLimit() {
                return limit;
        }


        /**
         * Returns the lower bound on the subordinate statement update time.
         *
         * @return The update time lower bound, {@code null} if none.
         */
        public Date getUpdatedAfter() {
                return updatedAfter;
        }


        /**
         * Returns the upper bound on the subordinate statement update time.
         *
         * @return The update time upper bound, {@code null} if none.
         */
        public Date getUpdatedBefore() {
                return updatedBefore;
        }


        /**
         * Returns {@code true} to request the {@code registered} and
         * {@code updated} audit timestamps.
         *
         * @return {@code true} to request the audit timestamps.
         */
        public boolean includeAuditTimestamps() {
                return auditTimestamps;
        }


        /**
         * Returns the additional claims to include for each returned entity.
         *
         * @return The additional claims, empty list if none.
         */
        public List<String> getClaims() {
                return claims;
        }


        @Override
        public Map<String, List<String>> toParameters() {

                Map<String, List<String>> params = new HashMap<>();
                if (getPrivateKeyJWT() != null) {
                        params.putAll(getPrivateKeyJWT().toParameters());
                }
                if (CollectionUtils.isNotEmpty(getEntityTypes())) {
                        params.put("entity_type", Identifier.toStringList(getEntityTypes()));
                }
                if (trustMarkedOnly()) {
                        params.put("trust_marked", Collections.singletonList(trustMarkedOnly() + ""));
                }
                if (CollectionUtils.isNotEmpty(getTrustMarkTypes())) {
                        params.put("trust_mark_type", Identifier.toStringList(getTrustMarkTypes()));
                }
                if (intermediateEntitiesOnly()) {
                        params.put("intermediate", Collections.singletonList(intermediateEntitiesOnly() + ""));
                }
                if (getFrom() != null) {
                        params.put("from", Collections.singletonList(getFrom().getValue()));
                }
                if (getLimit() != null) {
                        params.put("limit", Collections.singletonList(getLimit().toString()));
                }
                if (getUpdatedAfter() != null) {
                        params.put("updated_after", Collections.singletonList(DateUtils.toSecondsSinceEpoch(getUpdatedAfter()) + ""));
                }
                if (getUpdatedBefore() != null) {
                        params.put("updated_before", Collections.singletonList(DateUtils.toSecondsSinceEpoch(getUpdatedBefore()) + ""));
                }
                if (includeAuditTimestamps()) {
                        params.put("audit_timestamps", Collections.singletonList(includeAuditTimestamps() + ""));
                }
                if (CollectionUtils.isNotEmpty(getClaims())) {
                        params.put("claims", Collections.singletonList(String.join(",", getClaims())));
                }
                return Collections.unmodifiableMap(params);
        }


        /**
         * Parses an extended subordinate listing request from the specified
         * parameters.
         *
         * @param method The HTTP method. Must not be {@code null}.
         * @param params The parameters. Must not be {@code null}.
         *
         * @return The extended subordinate listing request.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExtendedSubordinateListingRequest parse(final HTTPRequest.Method method,
                                                              final Map<String, List<String>> params)
                throws ParseException {

                Builder builder = new Builder((URI) null);

                if (HTTPRequest.Method.POST.equals(method)) {
                        builder.privateKeyJWT(RequestAuthenticationUtils.parsePrivateKeyJWT(params));
                }

                List<String> entityTypeValues = params.get("entity_type");
                if (CollectionUtils.isNotEmpty(entityTypeValues)) {
                        Set<EntityType> entityTypes = new HashSet<>();
                        for (String v: entityTypeValues) {
                                if (StringUtils.isNotBlank(v)) {
                                        entityTypes.add(EntityType.parse(v));
                                }
                        }
                        builder.entityTypes(entityTypes);
                }

                builder.trustMarkedOnly("true".equals(MultivaluedMapUtils.getFirstValue(params, "trust_marked")));

                List<String> trustMarkTypeValues = params.get("trust_mark_type");
                if (CollectionUtils.isNotEmpty(trustMarkTypeValues)) {
                        Set<TrustMarkType> trustMarkTypes = new HashSet<>();
                        for (String v: trustMarkTypeValues) {
                                if (StringUtils.isNotBlank(v)) {
                                        trustMarkTypes.add(new TrustMarkType(v));
                                }
                        }
                        builder.trustMarkTypes(trustMarkTypes);
                }

                builder.intermediateEntitiesOnly("true".equals(MultivaluedMapUtils.getFirstValue(params, "intermediate")));

                String fromValue = MultivaluedMapUtils.getFirstValue(params, "from");
                if (StringUtils.isNotBlank(fromValue)) {
                        builder.from(new SubordinateListingPageToken(fromValue));
                }

                String limitValue = MultivaluedMapUtils.getFirstValue(params, "limit");
                if (StringUtils.isNotBlank(limitValue)) {
                        try {
                                builder.limit(Integer.parseInt(limitValue));
                        } catch (NumberFormatException e) {
                                throw new ParseException("Invalid limit parameter");
                        }
                }

                String updatedAfterValue = MultivaluedMapUtils.getFirstValue(params, "updated_after");
                if (StringUtils.isNotBlank(updatedAfterValue)) {
                        builder.updatedAfter(parseEpochSeconds(updatedAfterValue, "updated_after"));
                }

                String updatedBeforeValue = MultivaluedMapUtils.getFirstValue(params, "updated_before");
                if (StringUtils.isNotBlank(updatedBeforeValue)) {
                        builder.updatedBefore(parseEpochSeconds(updatedBeforeValue, "updated_before"));
                }

                builder.auditTimestamps("true".equals(MultivaluedMapUtils.getFirstValue(params, "audit_timestamps")));

                String claimsValue = MultivaluedMapUtils.getFirstValue(params, "claims");
                if (StringUtils.isNotBlank(claimsValue)) {
                        List<String> claims = new LinkedList<>();
                        for (String v: claimsValue.split(",")) {
                                if (StringUtils.isNotBlank(v)) {
                                        claims.add(v.trim());
                                }
                        }
                        builder.claims(claims);
                }

                return builder.build();
        }


        private static Date parseEpochSeconds(final String value, final String paramName)
                throws ParseException {

                try {
                        return DateUtils.fromSecondsSinceEpoch(Long.parseLong(value.trim()));
                } catch (NumberFormatException e) {
                        throw new ParseException("Invalid " + paramName + " parameter");
                }
        }


        /**
         * Parses an extended subordinate listing request from the specified HTTP
         * request.
         *
         * @param httpRequest The HTTP request. Must not be {@code null}.
         *
         * @return The extended subordinate listing request.
         *
         * @throws ParseException If parsing failed.
         */
        public static ExtendedSubordinateListingRequest parse(final HTTPRequest httpRequest)
                throws ParseException {

                httpRequest.ensureMethods(HTTPRequest.Method.GET, HTTPRequest.Method.POST);

                ExtendedSubordinateListingRequest request;
                if (HTTPRequest.Method.GET.equals(httpRequest.getMethod())) {
                        request = parse(HTTPRequest.Method.GET, httpRequest.getQueryStringParameters());
                } else {
                        request = parse(HTTPRequest.Method.POST, httpRequest.getBodyAsFormParameters());
                }

                return new Builder(URIUtils.getBaseURI(httpRequest.getURI()))
                        .privateKeyJWT(request.getPrivateKeyJWT())
                        .entityTypes(request.getEntityTypes())
                        .trustMarkedOnly(request.trustMarkedOnly())
                        .trustMarkTypes(request.getTrustMarkTypes())
                        .intermediateEntitiesOnly(request.intermediateEntitiesOnly())
                        .from(request.getFrom())
                        .limit(request.getLimit())
                        .updatedAfter(request.getUpdatedAfter())
                        .updatedBefore(request.getUpdatedBefore())
                        .auditTimestamps(request.includeAuditTimestamps())
                        .claims(request.getClaims())
                        .build();
        }


        /**
         * Extended subordinate listing request builder.
         */
        public static class Builder {


                private final URI endpoint;
                private PrivateKeyJWT privateKeyJWT;
                private Set<EntityType> entityTypes;
                private boolean trustMarked;
                private Set<TrustMarkType> trustMarkTypes;
                private boolean intermediate;
                private SubordinateListingPageToken from;
                private Integer limit;
                private Date updatedAfter;
                private Date updatedBefore;
                private boolean auditTimestamps;
                private List<String> claims;


                /**
                 * Creates a new extended subordinate listing request builder.
                 *
                 * @param endpoint The extended subordinate list endpoint. Must
                 *                 not be {@code null}.
                 */
                public Builder(final URI endpoint) {
                        this.endpoint = endpoint;
                }


                /**
                 * Sets the {@code private_key_jwt} authentication.
                 *
                 * @param privateKeyJWT The {@code private_key_jwt}
                 *                      authentication, {@code null} if none.
                 *
                 * @return This builder.
                 */
                public Builder privateKeyJWT(final PrivateKeyJWT privateKeyJWT) {
                        this.privateKeyJWT = privateKeyJWT;
                        return this;
                }


                /**
                 * Sets the entity types to include in the listing.
                 *
                 * @param entityTypes The entity types, empty set or {@code null}
                 *                    for any.
                 *
                 * @return This builder.
                 */
                public Builder entityTypes(final Set<EntityType> entityTypes) {
                        this.entityTypes = entityTypes;
                        return this;
                }


                /**
                 * Sets whether to include only entities with valid trust marks.
                 *
                 * @param trustMarked {@code true} to include only entities with
                 *                    valid trust marks.
                 *
                 * @return This builder.
                 */
                public Builder trustMarkedOnly(final boolean trustMarked) {
                        this.trustMarked = trustMarked;
                        return this;
                }


                /**
                 * Sets the trust mark types to filter the entities.
                 *
                 * @param trustMarkTypes The trust mark types, empty set or
                 *                       {@code null} for any.
                 *
                 * @return This builder.
                 */
                public Builder trustMarkTypes(final Set<TrustMarkType> trustMarkTypes) {
                        this.trustMarkTypes = trustMarkTypes;
                        return this;
                }


                /**
                 * Sets whether to include only intermediate entities.
                 *
                 * @param intermediate {@code true} to include only intermediate
                 *                     entities.
                 *
                 * @return This builder.
                 */
                public Builder intermediateEntitiesOnly(final boolean intermediate) {
                        this.intermediate = intermediate;
                        return this;
                }


                /**
                 * Sets the opaque pagination pointer.
                 *
                 * @param from The pagination pointer, {@code null} if none.
                 *
                 * @return This builder.
                 */
                public Builder from(final SubordinateListingPageToken from) {
                        this.from = from;
                        return this;
                }


                /**
                 * Sets the requested maximum number of results.
                 *
                 * @param limit The limit, {@code null} if none.
                 *
                 * @return This builder.
                 */
                public Builder limit(final Integer limit) {
                        this.limit = limit;
                        return this;
                }


                /**
                 * Sets the lower bound on the subordinate statement update time.
                 *
                 * @param updatedAfter The update time lower bound, {@code null}
                 *                     if none.
                 *
                 * @return This builder.
                 */
                public Builder updatedAfter(final Date updatedAfter) {
                        this.updatedAfter = updatedAfter;
                        return this;
                }


                /**
                 * Sets the upper bound on the subordinate statement update time.
                 *
                 * @param updatedBefore The update time upper bound, {@code null}
                 *                      if none.
                 *
                 * @return This builder.
                 */
                public Builder updatedBefore(final Date updatedBefore) {
                        this.updatedBefore = updatedBefore;
                        return this;
                }


                /**
                 * Sets whether to request the {@code registered} and
                 * {@code updated} audit timestamps.
                 *
                 * @param auditTimestamps {@code true} to request the audit
                 *                        timestamps.
                 *
                 * @return This builder.
                 */
                public Builder auditTimestamps(final boolean auditTimestamps) {
                        this.auditTimestamps = auditTimestamps;
                        return this;
                }


                /**
                 * Sets the additional claims to include for each returned entity.
                 *
                 * @param claims The additional claims, empty list or {@code null}
                 *               if none.
                 *
                 * @return This builder.
                 */
                public Builder claims(final List<String> claims) {
                        this.claims = claims;
                        return this;
                }


                /**
                 * Builds a new extended subordinate listing request.
                 *
                 * @return The extended subordinate listing request.
                 */
                public ExtendedSubordinateListingRequest build() {
                        return new ExtendedSubordinateListingRequest(this);
                }
        }
}
