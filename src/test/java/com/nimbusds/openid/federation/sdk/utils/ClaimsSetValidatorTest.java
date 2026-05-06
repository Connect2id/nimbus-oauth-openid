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

package com.nimbusds.openid.federation.sdk.utils;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSet;
import com.nimbusds.openid.federation.sdk.utils.ClaimsSetValidator;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;


public class ClaimsSetValidatorTest extends TestCase {


        public void testEnsureRequiredClaimsPresence() throws ParseException {

                ClaimsSet claimsSet = new ClaimsSet();
                claimsSet.setClaim("a", "apples");
                claimsSet.setClaim("b", "broccoli");
                claimsSet.setClaim("c", "cinnamon");

                ClaimsSetValidator.ensureRequiredClaimsPresence(claimsSet, null);

                ClaimsSetValidator.ensureRequiredClaimsPresence(claimsSet, Collections.<String>emptySet());

                ClaimsSetValidator.ensureRequiredClaimsPresence(claimsSet, Collections.singleton("a"));

                ClaimsSetValidator.ensureRequiredClaimsPresence(claimsSet, new HashSet<>(Arrays.asList("a", "b")));

                ClaimsSetValidator.ensureRequiredClaimsPresence(claimsSet, new HashSet<>(Arrays.asList("a", "b", "c")));

                try {
                        ClaimsSetValidator.ensureRequiredClaimsPresence(claimsSet, new HashSet<>(Arrays.asList("a", "b", "c", "d")));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing d", e.getMessage());
                }

                try {
                        ClaimsSetValidator.ensureRequiredClaimsPresence(claimsSet, Collections.singleton("d"));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing d", e.getMessage());
                }
        }
}
