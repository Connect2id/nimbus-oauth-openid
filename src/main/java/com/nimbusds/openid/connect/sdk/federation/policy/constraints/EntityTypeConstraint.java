/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2023, Connect2id Ltd and contributors.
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

package com.nimbusds.openid.connect.sdk.federation.policy.constraints;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import net.jcip.annotations.Immutable;

import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;


/**
 * Entity type constraint.
 *
 * <p>Related specifications:
 *
 * <ul>
 *     <li>OpenID Federation 1.0.
 * </ul>
 */
@Immutable
public final class EntityTypeConstraint {
	
	
	/**
	 * Any entity types allowed constant.
	 */
	public static final EntityTypeConstraint ALLOW_ANY = new EntityTypeConstraint(null);
	
	
	/**
	 * The allowed entity types.
	 */
	private final Set<EntityType> allowed;
	
	
	/**
	 * Creates a new entity type constraint.
	 *
	 * @param allowed The allowed entity types, {@code null} to allow any,
	 *                empty set to allow none, save for the
	 *                {@link EntityType#FEDERATION_ENTITY
	 *                federation_entity} type. The
	 *                {@link EntityType#FEDERATION_ENTITY federation_entity}
	 *                must not be included.
	 */
	public EntityTypeConstraint(final Set<EntityType> allowed) {
		if (CollectionUtils.contains(allowed, EntityType.FEDERATION_ENTITY)) {
			throw new IllegalArgumentException("The " + EntityType.FEDERATION_ENTITY + " must not be included");
		}
		this.allowed = allowed;
	}
	
	
	/**
	 * Returns {@code true} if any entity types are allowed.
	 *
	 * @return {@code true} if any entity types are allowed.
	 */
	public boolean allowsAny() {
		return allowed == null;
	}


	/**
	 * Returns {@code true} if no entity types, save for
	 * {@link EntityType#FEDERATION_ENTITY federation_entity}, are allowed.
	 *
	 * @return {@code true} if no entity types are allowed.
	 */
	public boolean allowsNone() {
		return allowed != null && allowed.isEmpty();
	}
	
	
	/**
	 * Returns the allowed entity types.
	 *
	 * @return The allowed entity types, {@code null} for any, empty
	 *         set for none, save for {@link EntityType#FEDERATION_ENTITY
	 *         federation_entity}.
	 */
	public Set<EntityType> getAllowed() {
		return allowed;
	}
	
	
	/**
	 * Returns the allowed entity types as a string list.
	 *
	 * @return The allowed entity types as a string list, {@code null} for
	 *         any, empty list for none, save for
	 *         {@link EntityType#FEDERATION_ENTITY federation_entity}.
	 */
	public List<String> getAllowedAsStringList() {
		if (allowsAny()) {
			return null;
		}
		return Identifier.toStringList(allowed);
	}
	
	
	/**
	 * Returns {@code true} if the specified entity type is allowed for an
	 * entity.
	 *
	 * @param type The entity type.
	 *
	 * @return {@code true} if the entity type is allowed, else
	 *         {@code false}.
	 */
	public boolean isAllowed(final EntityType type) {
		return allowsAny() || EntityType.FEDERATION_ENTITY.equals(type) || allowed.contains(type);
	}
	
	
	@Override
	public String toString() {
		if (allowsAny()) {
			return "null";
		}
		return allowed.toString();
	}
	
	
	@Override
	public boolean equals(Object o) {
		if (this == o) return true;
		if (!(o instanceof EntityTypeConstraint)) return false;
		EntityTypeConstraint that = (EntityTypeConstraint) o;
		return Objects.equals(getAllowed(), that.getAllowed());
	}
	
	
	@Override
	public int hashCode() {
		return Objects.hash(getAllowed());
	}
	
	
	/**
	 * Parses an entity type constraint.
	 *
	 * @param values The string values, {@code null} if not specified.
	 *
	 * @return The parsed entity type constraint.
	 *
	 * @throws ParseException If parsing failed.
	 */
	public static EntityTypeConstraint parse(final List<String> values)
		throws ParseException {
		
		if (values == null) {
			return ALLOW_ANY;
		}
		
		Set<EntityType> types = new HashSet<>();
		
		for (String v: values) {
			types.add(EntityType.parse(v));
		}

		try {
			return new EntityTypeConstraint(types);
		} catch (IllegalArgumentException e) {
			throw new ParseException(e.getMessage(), e);
		}
	}
}
