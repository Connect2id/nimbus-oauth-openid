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

package com.nimbusds.oauth2.sdk.assertions.saml2;


import com.nimbusds.jwt.proc.ClockSkewAware;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.Date;
import java.util.HashSet;

import static org.junit.jupiter.api.Assertions.*;


/**
 * Tests the SAML 2.0 assertion details verifier.
 */
class SAML2AssertionDetailsVerifierTest {


        @Test
        void clockSkewSettings() {

                assertEquals(60, SAML2AssertionDetailsVerifier.DEFAULT_MAX_CLOCK_SKEW_SECONDS);

                SAML2AssertionDetailsVerifier verifier = new SAML2AssertionDetailsVerifier(
                        new HashSet<>(Collections.singletonList(new Audience("https://c2id.com/token"))));

                assertInstanceOf(ClockSkewAware.class, verifier);

                assertEquals(SAML2AssertionDetailsVerifier.DEFAULT_MAX_CLOCK_SKEW_SECONDS, verifier.getMaxClockSkew());
                verifier.setMaxClockSkew(120);
                assertEquals(120, verifier.getMaxClockSkew());
        }


        @Test
        void good()
                throws Exception {

                SAML2AssertionDetailsVerifier verifier = new SAML2AssertionDetailsVerifier(
                        new HashSet<>(Collections.singletonList(new Audience("https://c2id.com/token"))));

                assertTrue(verifier.getExpectedAudience().contains(new Audience("https://c2id.com/token")));

                SAML2AssertionDetails details = new SAML2AssertionDetails(
                        new Issuer("123"),
                        new Subject("alice"),
                        new Audience("https://c2id.com/token"));

                verifier.verify(details);
        }


        @Test
        void expired() {

                SAML2AssertionDetailsVerifier verifier = new SAML2AssertionDetailsVerifier(
                        new HashSet<>(Collections.singletonList(new Audience("https://c2id.com/token"))));

                verifier.setMaxClockSkew(0);

                final Date now = new Date();
                final Date oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000L);
                final Date twoHoursAgo = new Date(now.getTime() - 2 * 60 * 60 * 1000L);

                SAML2AssertionDetails details = new SAML2AssertionDetails(
                        new Issuer("123"),
                        new Subject("alice"),
                        null,
                        twoHoursAgo,
                        null,
                        new Audience("https://c2id.com/token").toSingleAudienceList(),
                        oneHourAgo,
                        twoHoursAgo,
                        twoHoursAgo,
                        new Identifier(),
                        null, null);

                try {
                        verifier.verify(details);
                        fail();
                } catch (BadSAML2AssertionException e) {
                        assertEquals("Expired SAML 2.0 assertion", e.getMessage());
                }
        }


        @Test
        void notBeforeWithSkew()
                throws Exception {

                SAML2AssertionDetailsVerifier verifier = new SAML2AssertionDetailsVerifier(
                        new HashSet<>(Collections.singletonList(new Audience("https://c2id.com/token"))));

                verifier.setMaxClockSkew(60);

                final Date now = new Date();
                final Date thirtySecondsAhead = new Date(now.getTime() + 30 * 1000L);
                final Date in5Mins = new Date(now.getTime() + 5 * 60 * 1000L);

                SAML2AssertionDetails details = new SAML2AssertionDetails(
                        new Issuer("123"),
                        new Subject("alice"),
                        null,
                        now,
                        null,
                        new Audience("https://c2id.com/token").toSingleAudienceList(),
                        in5Mins,
                        thirtySecondsAhead,
                        thirtySecondsAhead,
                        new Identifier(),
                        null, null);

                verifier.verify(details);
        }


        @Test
        void expiredWithSkew()
                throws Exception {

                SAML2AssertionDetailsVerifier verifier = new SAML2AssertionDetailsVerifier(
                        new HashSet<>(Collections.singletonList(new Audience("https://c2id.com/token"))));

                verifier.setMaxClockSkew(60);

                final Date now = new Date();
                final Date thirtySecondsAhead = new Date(now.getTime() + 30 * 1000L);

                SAML2AssertionDetails details = new SAML2AssertionDetails(
                        new Issuer("123"),
                        new Subject("alice"),
                        null,
                        now,
                        null,
                        new Audience("https://c2id.com/token").toSingleAudienceList(),
                        thirtySecondsAhead,
                        now,
                        now,
                        new Identifier(),
                        null, null);

                verifier.verify(details);
        }
}
