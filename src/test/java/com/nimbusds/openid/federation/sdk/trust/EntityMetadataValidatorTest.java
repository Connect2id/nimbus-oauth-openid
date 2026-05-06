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

package com.nimbusds.openid.federation.sdk.trust;


import java.net.URI;
import java.util.Arrays;

import com.nimbusds.openid.federation.sdk.trust.EntityMetadataValidator;
import com.nimbusds.openid.federation.sdk.trust.InvalidEntityMetadataException;
import junit.framework.TestCase;
import net.minidev.json.JSONObject;

import com.nimbusds.openid.federation.sdk.entities.EntityID;
import com.nimbusds.openid.federation.sdk.entities.EntityType;
import com.nimbusds.openid.federation.sdk.registration.ClientRegistrationType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;


public class EntityMetadataValidatorTest extends TestCase {


	public static class RPMetadataMustBePresentValidator implements EntityMetadataValidator {
		
		
		@Override
		public EntityType getType() {
			return EntityType.OPENID_RELYING_PARTY;
		}
		
		
		@Override
		public void validate(final EntityID entityID, final JSONObject metadata) throws InvalidEntityMetadataException {
		
			if (metadata == null || metadata.isEmpty()) {
				throw new InvalidEntityMetadataException("Missing required RP metadata for " + entityID);
			}
		}
	}
	
	
	public void testRPMetadataMustBePresentValidator() throws InvalidEntityMetadataException {
		
		RPMetadataMustBePresentValidator validator = new RPMetadataMustBePresentValidator();
		assertEquals(EntityType.OPENID_RELYING_PARTY, validator.getType());
		
		EntityID entityID = new EntityID("https://rp.example.com");
		
		try {
			validator.validate(entityID, null);
			fail();
		} catch (InvalidEntityMetadataException e) {
			assertEquals("Missing required RP metadata for " + entityID, e.getMessage());
		}
		
		OIDCClientMetadata rpMetadata = new OIDCClientMetadata();
		rpMetadata.setRedirectionURI(URI.create("https://rp.example.com/cb"));
		rpMetadata.applyDefaults();
		rpMetadata.setClientRegistrationTypes(Arrays.asList(ClientRegistrationType.EXPLICIT, ClientRegistrationType.AUTOMATIC));
		
		// Pass
		validator.validate(entityID, rpMetadata.toJSONObject());
	}
}
