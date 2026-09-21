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
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.SubordinateStatement;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONObject;

import java.util.Date;
import java.util.Objects;


/**
 * Subordinate entity record, as returned in the
 * {@code immediate_subordinate_entities} array of a
 * {@link ExtendedSubordinateListingSuccessResponse}. Whether the record
 * represents an immediate subordinate is determined by the API contract, not
 * by this class.
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Federation Extended Subordinate Listing 1.0, section 3.3.
 * </ul>
 */
@Immutable
public final class SubordinateRecord {


        /**
         * The reserved claim names with a dedicated accessor.
         */
        private static final String ID_CLAIM_NAME = "id";
        private static final String SUBORDINATE_STATEMENT_CLAIM_NAME = "subordinate_statement";
        private static final String REGISTERED_CLAIM_NAME = "registered";
        private static final String UPDATED_CLAIM_NAME = "updated";


        /**
         * The entity identifier of the subject entity.
         */
        private final EntityID id;


        /**
         * The subordinate statement, {@code null} if not specified.
         */
        private final SubordinateStatement subordinateStatement;


        /**
         * The time when the entity was registered, {@code null} if not
         * specified.
         */
        private final Date registered;


        /**
         * The time when the entity was updated, {@code null} if not specified.
         */
        private final Date updated;


        /**
         * The additional selected claims, empty if none.
         */
        private final JSONObject additionalClaims;


        /**
         * Creates a new immediate subordinate record.
         *
         * @param id The entity identifier. Must not be {@code null}.
         */
        public SubordinateRecord(final EntityID id) {
                this(id, null, null, null, null);
        }


        /**
         * Creates a new immediate subordinate record.
         *
         * @param id                   The entity identifier. Must not be
         *                             {@code null}.
         * @param subordinateStatement The subordinate statement, {@code null}
         *                             if not specified.
         * @param registered           The time when the entity was registered,
         *                             {@code null} if not specified.
         * @param updated              The time when the entity was updated,
         *                             {@code null} if not specified.
         * @param additionalClaims     The additional selected claims (such as
         *                             {@code trust_marks} or {@code metadata}),
         *                             {@code null} if none.
         */
        public SubordinateRecord(final EntityID id,
                                    final SubordinateStatement subordinateStatement,
                                    final Date registered,
                                    final Date updated,
                                    final JSONObject additionalClaims) {

                this.id = Objects.requireNonNull(id);
                this.subordinateStatement = subordinateStatement;
                this.registered = registered;
                this.updated = updated;
                this.additionalClaims = additionalClaims != null ?
                        additionalClaims :
                        new JSONObject();
        }


        /**
         * Returns the entity identifier of the subject entity.
         *
         * @return The entity identifier.
         */
        public EntityID getID() {

                return id;
        }


        /**
         * Returns the subordinate statement. Signature or expiration validation
         * is not performed.
         *
         * @return The subordinate statement, {@code null} if not specified.
         */
        public SubordinateStatement getSubordinateStatement() {

                return subordinateStatement;
        }


        /**
         * Returns the time when the entity was registered.
         *
         * @return The registration time, {@code null} if not specified.
         */
        public Date getRegistrationTime() {

                return registered;
        }


        /**
         * Returns the time when the entity was updated.
         *
         * @return The update time, {@code null} if not specified.
         */
        public Date getUpdateTime() {

                return updated;
        }


        /**
         * Returns the additional selected claims (such as {@code trust_marks} or
         * {@code metadata}).
         *
         * @return The additional claims, empty JSON object if none.
         */
        public JSONObject getAdditionalClaims() {

                return additionalClaims;
        }


        /**
         * Returns a JSON object representation of this immediate subordinate
         * record.
         *
         * @return The JSON object.
         */
        public JSONObject toJSONObject() {

                JSONObject o = new JSONObject();
                o.putAll(getAdditionalClaims());
                o.put(ID_CLAIM_NAME, getID().getValue());
                if (getSubordinateStatement() != null) {
                        o.put(SUBORDINATE_STATEMENT_CLAIM_NAME, getSubordinateStatement().getSignedJWT().serialize());
                }
                if (getRegistrationTime() != null) {
                        o.put(REGISTERED_CLAIM_NAME, DateUtils.toSecondsSinceEpoch(getRegistrationTime()));
                }
                if (getUpdateTime() != null) {
                        o.put(UPDATED_CLAIM_NAME, DateUtils.toSecondsSinceEpoch(getUpdateTime()));
                }
                return o;
        }


        /**
         * Parses an immediate subordinate record from the specified JSON object.
         *
         * @param jsonObject The JSON object. Must not be {@code null}.
         *
         * @return The immediate subordinate record.
         *
         * @throws ParseException If parsing failed.
         */
        public static SubordinateRecord parse(final JSONObject jsonObject)
                throws ParseException {

                EntityID id = EntityID.parse(JSONObjectUtils.getString(jsonObject, ID_CLAIM_NAME));

                SubordinateStatement subordinateStatement = null;
                if (jsonObject.containsKey(SUBORDINATE_STATEMENT_CLAIM_NAME)) {
                        subordinateStatement = SubordinateStatement.parse(
                                JSONObjectUtils.getString(jsonObject, SUBORDINATE_STATEMENT_CLAIM_NAME));
                }

                Date registered = null;
                if (jsonObject.containsKey(REGISTERED_CLAIM_NAME)) {
                        registered = DateUtils.fromSecondsSinceEpoch(JSONObjectUtils.getLong(jsonObject, REGISTERED_CLAIM_NAME));
                }

                Date updated = null;
                if (jsonObject.containsKey(UPDATED_CLAIM_NAME)) {
                        updated = DateUtils.fromSecondsSinceEpoch(JSONObjectUtils.getLong(jsonObject, UPDATED_CLAIM_NAME));
                }

                JSONObject additionalClaims = new JSONObject(jsonObject);
                additionalClaims.remove(ID_CLAIM_NAME);
                additionalClaims.remove(SUBORDINATE_STATEMENT_CLAIM_NAME);
                additionalClaims.remove(REGISTERED_CLAIM_NAME);
                additionalClaims.remove(UPDATED_CLAIM_NAME);

                return new SubordinateRecord(id, subordinateStatement, registered, updated, additionalClaims);
        }
}
