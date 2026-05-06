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

package com.nimbusds.openid.federation.sdk.trust.marks;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMark;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkClaimsSet;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkEntry;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkID;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import java.util.UUID;


public class TrustMarkEntryTest extends TestCase {


	public void testConstructor() throws JOSEException, ParseException {
		
		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(
			new Issuer("https://tm.example.com"),
			new Subject("https://op.example.com"),
			new TrustMarkID("tm-1"),
			DateUtils.fromSecondsSinceEpoch(1000));

		TrustMark tm = TrustMark.sign(claimsSet, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());
		
		TrustMarkEntry entry = new TrustMarkEntry(tm);
		
		assertEquals(claimsSet.getID(), entry.getID());
		assertEquals(claimsSet.getID(), entry.getKey());
		
		assertEquals(tm, entry.getTrustMark());
		assertEquals(tm, entry.getValue());
		
		try {
			entry.setValue(tm);
			fail();
		} catch (UnsupportedOperationException e) {
			assertNull(e.getMessage());
		}
		
		JSONObject jsonObject = entry.toJSONObject();
		assertEquals(claimsSet.getID().getValue(), jsonObject.get("id"));
		assertEquals(tm.getSignedJWT().serialize(), jsonObject.get("trust_mark"));
		assertEquals(2, jsonObject.size());
		
		entry = TrustMarkEntry.parse(jsonObject);
		
		assertEquals(claimsSet.getID(), entry.getID());
		assertEquals(tm.getSignedJWT().serialize(), entry.getTrustMark().getSignedJWT().serialize());
	}


	public void testParse_id_and_tmID_doNotMatch() throws JOSEException {

		TrustMarkClaimsSet claimsSet = new TrustMarkClaimsSet(
			new Issuer("https://tm.example.com"),
			new Subject("https://op.example.com"),
			new TrustMarkID("tm-1"),
			DateUtils.fromSecondsSinceEpoch(1000));

		TrustMark tm = TrustMark.sign(claimsSet, new RSAKeyGenerator(2048).keyIDFromThumbprint(true).generate());

		JSONObject jsonObject = tm.toEntry().toJSONObject();
		jsonObject.put("id", UUID.randomUUID().toString()); // change ID

		try {
			TrustMarkEntry.parse(jsonObject);
			fail();
		} catch (ParseException e) {
			assertEquals("The id must must match the trust mark id", e.getMessage());
		}
	}
	
	
	public void testConstructor_nullTrustMark() {
		try {
			new TrustMarkEntry(null);
			fail();
		} catch (NullPointerException e) {
			assertEquals("The trust mark must not be null", e.getMessage());
		}
	}
	
	
	public void testParse_rejectEmpty() {
		
		try {
			TrustMarkEntry.parse(new JSONObject());
			fail();
		} catch (ParseException e) {
			assertEquals("Missing JSON object member with key id", e.getMessage());
		}
	}


	public void testParse_illegalJWT() {
		
		JSONObject o = new JSONObject();
		o.put("id", UUID.randomUUID().toString());
		o.put("trust_mark", "abc.def.ghi");
		
		try {
			TrustMarkEntry.parse(o);
			fail();
		} catch (ParseException e) {
			assertEquals("Invalid trust mark: Invalid JWS header: Invalid JSON object", e.getMessage());
		}
	}
}
