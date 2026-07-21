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

package com.nimbusds.openid.federation.sdk.policy.constraints;

import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.policy.constraints.EntityIDExactMatch;
import com.nimbusds.openid.federation.sdk.policy.constraints.EntityIDMatch;
import com.nimbusds.openid.federation.sdk.policy.constraints.EntityIDSubtreeMatch;
import com.nimbusds.openid.federation.sdk.policy.constraints.NamingConstraints;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class NamingConstraintsTest {


	@Test
	void none() throws Exception {

                for (NamingConstraints namingConstraints: Arrays.asList(
                        new NamingConstraints(null, null),
                        NamingConstraints.NONE)) {

                        assertNull(namingConstraints.getPermittedEntityIDs());
                        assertNull(namingConstraints.getExcludedEntityIDs());

                        namingConstraints.isPermitted(new EntityID("https://op.example.com"));

                        assertNull(namingConstraints.toJSONObject());

                        NamingConstraints parsed = NamingConstraints.parse(namingConstraints.toJSONObject());

                        assertNull(parsed.getPermittedEntityIDs());
                        assertNull(parsed.getExcludedEntityIDs());

                        assertEquals(namingConstraints, parsed);
                        assertEquals(namingConstraints.hashCode(), parsed.hashCode());
                }
        }


	@Test
	void withPermitted() throws Exception {

                List<EntityIDMatch> permitted = Collections.singletonList(
                        (EntityIDMatch) new EntityIDSubtreeMatch("https://.example.com")
                );

                NamingConstraints namingConstraints = new NamingConstraints(permitted, null);

                assertEquals(permitted, namingConstraints.getPermittedEntityIDs());
                assertNull(namingConstraints.getExcludedEntityIDs());

                JSONObject jsonObject = namingConstraints.toJSONObject();
                assertEquals(Collections.singletonList("https://.example.com"), JSONObjectUtils.getStringList(jsonObject, "permitted"));
                assertEquals(1, jsonObject.size());

                assertEquals("{\"permitted\":[\"https:\\/\\/.example.com\"]}", namingConstraints.toJSONString());

                NamingConstraints parsed = NamingConstraints.parse(jsonObject);

                assertEquals(namingConstraints, parsed);
        }


	@Test
	void withExcluded() throws Exception {

                List<EntityIDMatch> excluded = Collections.singletonList(
                        (EntityIDMatch) new EntityIDExactMatch(new EntityID("https://op.example.com"))
                );

                NamingConstraints namingConstraints = new NamingConstraints(null, excluded);

                assertNull(namingConstraints.getPermittedEntityIDs());
                assertEquals(excluded, namingConstraints.getExcludedEntityIDs());

                JSONObject jsonObject = namingConstraints.toJSONObject();
                assertEquals(Collections.singletonList("https://op.example.com"), JSONObjectUtils.getStringList(jsonObject, "excluded"));
                assertEquals(1, jsonObject.size());

                assertEquals("{\"excluded\":[\"https:\\/\\/op.example.com\"]}", namingConstraints.toJSONString());

                NamingConstraints parsed = NamingConstraints.parse(jsonObject);

                assertEquals(namingConstraints, parsed);
        }
}
