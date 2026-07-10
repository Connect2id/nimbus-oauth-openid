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

package com.nimbusds.openid.federation.sdk.trust.marks;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.fail;


public class TrustMarkStatusTest {


	@Test
	public void testConstants() {

		assertEquals("active", TrustMarkStatus.ACTIVE.getValue());
		assertEquals("expired", TrustMarkStatus.EXPIRED.getValue());
		assertEquals("revoked", TrustMarkStatus.REVOKED.getValue());
		assertEquals("invalid", TrustMarkStatus.INVALID.getValue());
	}


	@Test
	public void testLifeCycle() throws ParseException {

		TrustMarkStatus status = new TrustMarkStatus("custom-status");
		assertEquals("custom-status", status.getValue());

		assertEquals(status, TrustMarkStatus.parse(status.getValue()));
		assertEquals(status.hashCode(), TrustMarkStatus.parse(status.getValue()).hashCode());
	}


	@Test
	public void testParse_standardValues() throws ParseException {

		assertSame(TrustMarkStatus.ACTIVE, TrustMarkStatus.parse("active"));
		assertSame(TrustMarkStatus.EXPIRED, TrustMarkStatus.parse("expired"));
		assertSame(TrustMarkStatus.REVOKED, TrustMarkStatus.parse("revoked"));
		assertSame(TrustMarkStatus.INVALID, TrustMarkStatus.parse("invalid"));
	}


	@Test
	public void testEquals() {

		assertEquals(TrustMarkStatus.ACTIVE, TrustMarkStatus.ACTIVE);
		assertNotEquals(TrustMarkStatus.ACTIVE, TrustMarkStatus.EXPIRED);
		assertNotEquals(new TrustMarkStatus("custom-a"), new TrustMarkStatus("custom-b"));
	}


	@Test
	public void testParse() {

		try {
			TrustMarkStatus.parse(null);
			fail();
		} catch (ParseException e) {
			assertEquals("The value must not be null or blank", e.getMessage());
		}

		try {
			TrustMarkStatus.parse("");
			fail();
		} catch (ParseException e) {
			assertEquals("The value must not be null or blank", e.getMessage());
		}

		try {
			TrustMarkStatus.parse(" ");
			fail();
		} catch (ParseException e) {
			assertEquals("The value must not be null or blank", e.getMessage());
		}
	}
}
