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

package com.nimbusds.openid.federation.sdk.api;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.trust.marks.TrustMarkType;
import org.junit.Test;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.*;

import static org.junit.Assert.*;


public class TrustMarkRequestTest {

        @Test
        public void testConstructor() throws Exception {
                URI endpoint = new URI("https://example.com/trust_mark");
                TrustMarkType trustMarkType = new TrustMarkType("https://example.com/trustmark/001");
                Subject subject = new Subject("https://entity.example.com");

                TrustMarkRequest request = new TrustMarkRequest(endpoint, trustMarkType, subject);

                assertEquals(endpoint, request.getEndpointURI());
                assertEquals(trustMarkType, request.getTrustMarkType());
                assertEquals(subject, request.getSubject());
                assertEquals(subject.getValue(), request.getSubjectEntityID().getValue());
        }

        @Test
        public void testConstructor_nullEndpoint() {
                TrustMarkType trustMarkType = new TrustMarkType("https://example.com/trustmark/001");
                Subject subject = new Subject("https://entity.example.com");
                TrustMarkRequest request = new TrustMarkRequest(null, trustMarkType, subject);
                assertNull(request.getEndpointURI());
                assertEquals(trustMarkType, request.getTrustMarkType());
                assertEquals(subject, request.getSubject());
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_nullTrustMarkType() throws Exception {
                URI endpoint = new URI("https://example.com/trust_mark");
                Subject subject = new Subject("https://entity.example.com");

                new TrustMarkRequest(endpoint, null, subject);
        }

        @Test(expected = NullPointerException.class)
        public void testConstructor_nullSubject() throws Exception {
                URI endpoint = new URI("https://example.com/trust_mark");
                TrustMarkType trustMarkType = new TrustMarkType("https://example.com/trustmark/001");

                new TrustMarkRequest(endpoint, trustMarkType, null);
        }

        @Test
        public void testGetSubjectEntityID() throws Exception {
                URI endpoint = new URI("https://example.com/trust_mark");
                TrustMarkType trustMarkType = new TrustMarkType("https://example.com/trustmark/001");
                Subject subject = new Subject("https://entity.example.com");

                TrustMarkRequest request = new TrustMarkRequest(endpoint, trustMarkType, subject);

                EntityID entityID = request.getSubjectEntityID();
                assertNotNull(entityID);
                assertEquals("https://entity.example.com", entityID.getValue());
        }

        @Test
        public void testToParameters() throws Exception {
                URI endpoint = new URI("https://example.com/trust_mark");
                TrustMarkType trustMarkType = new TrustMarkType("https://example.com/trustmark/001");
                Subject subject = new Subject("https://entity.example.com");

                TrustMarkRequest request = new TrustMarkRequest(endpoint, trustMarkType, subject);

                Map<String, List<String>> params = request.toParameters();

                assertNotNull(params);
                assertEquals(2, params.size());
                assertTrue(params.containsKey("trust_mark_type"));
                assertTrue(params.containsKey("sub"));
                assertEquals("https://example.com/trustmark/001", params.get("trust_mark_type").get(0));
                assertEquals("https://entity.example.com", params.get("sub").get(0));
        }

        @Test
        public void testRequiresPOST() throws Exception {
                URI endpoint = new URI("https://example.com/trust_mark");
                TrustMarkType trustMarkType = new TrustMarkType("https://example.com/trustmark/001");
                Subject subject = new Subject("https://entity.example.com");

                TrustMarkRequest request = new TrustMarkRequest(endpoint, trustMarkType, subject);

                assertTrue(request.requiresPOST());
        }

        @Test
        public void testParse_fromParameters() throws Exception {
                Map<String, List<String>> params = new HashMap<>();
                params.put("trust_mark_type", Collections.singletonList("https://example.com/trustmark/001"));
                params.put("sub", Collections.singletonList("https://entity.example.com"));

                TrustMarkRequest request = TrustMarkRequest.parse(params);

                assertNotNull(request);
                assertNull(request.getEndpointURI());
                assertEquals("https://example.com/trustmark/001", request.getTrustMarkType().getValue());
                assertEquals("https://entity.example.com", request.getSubject().getValue());
        }

        @Test
        public void testParse_missingTrustMarkType() throws Exception {
                Map<String, List<String>> params = new HashMap<>();
                params.put("sub", Collections.singletonList("https://entity.example.com"));

                try {
                        TrustMarkRequest.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark_type", e.getMessage());
                }
        }

        @Test
        public void testParse_blankTrustMarkType() {
                Map<String, List<String>> params = new HashMap<>();
                params.put("trust_mark_type", Collections.singletonList(""));
                params.put("sub", Collections.singletonList("https://entity.example.com"));

                try {
                        TrustMarkRequest.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid trust_mark_type", e.getMessage());
                }
        }

        @Test
        public void testParse_missingSub() {
                Map<String, List<String>> params = new HashMap<>();
                params.put("trust_mark_type", Collections.singletonList("https://example.com/trustmark/001"));

                try {
                        TrustMarkRequest.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
        }

        @Test
        public void testParse_blankSub() {
                Map<String, List<String>> params = new HashMap<>();
                params.put("trust_mark_type", Collections.singletonList("https://example.com/trustmark/001"));
                params.put("sub", Collections.singletonList(""));

                try {
                        TrustMarkRequest.parse(params);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing or invalid sub", e.getMessage());
                }
        }

        @Test
        public void testParse_fromHTTPRequest() throws Exception {
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET,
                        new URI("https://example.com/trust_mark?trust_mark_type=https://example.com/trustmark/001&sub=https://entity.example.com"));

                TrustMarkRequest request = TrustMarkRequest.parse(httpRequest);

                assertNotNull(request);
                assertEquals(new URI("https://example.com/trust_mark?trust_mark_type=https://example.com/trustmark/001&sub=https://entity.example.com"),
                        request.getEndpointURI());
                assertEquals("https://example.com/trustmark/001", request.getTrustMarkType().getValue());
                assertEquals("https://entity.example.com", request.getSubject().getValue());
        }

        @Test
        public void testParse_fromHTTPRequest_invalidMethod() throws URISyntaxException {
                HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST,
                        new URI("https://example.com/trust_mark?trust_mark_type=https://example.com/trustmark/001&sub=https://entity.example.com"));

                try {
                        TrustMarkRequest.parse(httpRequest);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP request method must be GET", e.getMessage());
                }
        }
}