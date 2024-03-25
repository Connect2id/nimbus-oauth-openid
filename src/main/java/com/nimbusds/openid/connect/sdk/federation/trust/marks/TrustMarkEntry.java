/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2021, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.trust.marks;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.jcip.annotations.Immutable;
import net.minidev.json.JSONObject;

import java.util.Map;
import java.util.Objects;


/**
 * Trust mark entry.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public final class TrustMarkEntry implements Map.Entry<Identifier, TrustMark> {
	
	
	/**
	 * The trust mark.
	 */
	private final TrustMark trustMark;
	
	
	/**
	 * Creates a new trust mark entry.
	 *
	 * @param trustMark The trust mark. Must not be {@code null}.
	 */
	public TrustMarkEntry(final TrustMark trustMark) {
		this.trustMark = Objects.requireNonNull(trustMark, "The trust mark must not be null");
	}
	
	
	/**
	 * Returns the trust mark identifier.
	 *
	 * @return The trust mark identifier.
	 */
	public Identifier getID() {
		return trustMark.getID();
	}
	
	
	/**
	 * Returns the trust mark.
	 *
	 * @return The trust mark.
	 */
	public TrustMark getTrustMark() {
		return trustMark;
	}
	
	
	@Override
	public Identifier getKey() {
		return getID();
	}
	
	
	@Override
	public TrustMark getValue() {
		return getTrustMark();
	}
	
	
	@Override
	public TrustMark setValue(TrustMark trustMark) {
		throw new UnsupportedOperationException();
	}
	
	
	/**
	 * Returns a JSON object representation of this entry.
	 *
	 * @return The JSON object.
	 */
	public JSONObject toJSONObject() {
		JSONObject o = new JSONObject();
		o.put("id", getID().getValue());
		o.put("trust_mark", getTrustMark().getSignedJWT().serialize());
		return o;
	}
	
	
	/**
	 * Parses a trust mark entry from the specified JSON object.
	 *
	 * @param jsonObject The JSON object. Must not be {@code null}.
	 *
	 * @return The trust mark entry.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static TrustMarkEntry parse(final JSONObject jsonObject)
		throws ParseException {
		
		String idString = JSONObjectUtils.getString(jsonObject, "id");
		String jwtString = JSONObjectUtils.getString(jsonObject, "trust_mark");

		TrustMark tm = TrustMark.parse(jwtString);

		if (! tm.getID().getValue().equals(idString)) {
			throw new ParseException("The id must must match the trust mark id");
		}

		return new TrustMarkEntry(tm);
	}
}
