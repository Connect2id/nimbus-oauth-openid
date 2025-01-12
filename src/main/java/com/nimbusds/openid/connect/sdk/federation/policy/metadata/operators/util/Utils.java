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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.util;


import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.Operator;

import java.util.Collection;
import java.util.List;


/**
 * Policy operator utilities.
 */
public class Utils {


	/**
	 * Throws an {@link IllegalStateException} if the operator is not
	 * configured.
	 *
	 * @param configValue The configured value, {@code null} if the
	 *                     operator is not configured.
	 */
	public static void ensureOperatorIsConfigured(final Object configValue) {
		if (configValue == null) {
			throw new IllegalStateException("The operator must be configured");
		}
	}


	/**
	 * Throws a {@link PolicyViolationException} if the metadata parameter
	 * value is {@code null}.
	 *
	 * @param paramValue The metadata parameter value.
	 *
	 * @throws PolicyViolationException If the metadata parameter value is
	 *                                  {@code null}.
	 */
	public static void ensureNonNullMetadataParameter(final Object paramValue)
		throws PolicyViolationException {

		if (paramValue == null) {
			throw new PolicyViolationException("The metadata parameter value must not be null");
		}
	}
	
	
	/**
	 * Casts an operator for a typed {@link Operator#mergeSubordinate}.
	 *
	 * @param op    The operator. Must not be {@code null}.
	 * @param clazz The target class. Must not be {@code null}.
	 * @param <T>   The return type.
	 *
	 * @return The cast policy operation.
	 *
	 * @throws PolicyViolationException If the cast failed.
	 */
	public static <T extends Operator> T castForMerge(final Operator op, final Class<T> clazz)
		throws PolicyViolationException {
		try {
			return (T) op;
		} catch (ClassCastException e) {
			throw new PolicyViolationException("The policy must be " + clazz.getName());
		}
	}
	
	
	/**
	 * Retrieves an operator of the specified type from a list.
	 *
	 * @param opList The operators list. May be {@code null}.
	 * @param clazz  The target class. Must not be {@code null}.
	 *
	 * @return The first found operator of the specified type, {@code null}
	 *         if not found.
	 */
	public static <T extends Operator> T getOperatorByType(final List<Operator> opList, final Class<T> clazz) {
		
		if (CollectionUtils.isEmpty(opList)) {
			return null;
		}
		
		for (Operator op: opList) {
			if (clazz.isAssignableFrom(op.getClass())) {
				return (T)op;
			}
		}
		
		return null;
	}


	/**
	 * Returns the operator that matches the specified type.
	 *
	 * @param o1    The first operator. May be {@code null}.
	 * @param o2    The second operator. May be {@code null}.
	 * @param clazz The target class. Must not be {@code null}.
	 *
	 * @return The operator of the specified type.
	 *
	 * @throws PolicyViolationException If neither operator is of the
	 *                                  expected type.
	 */
	public static <T extends Operator> T getOperatorByType(final Operator o1, final Operator o2, final Class<T> clazz)
		throws PolicyViolationException {

		if (clazz.isAssignableFrom(o1.getClass())) {
			return (T) o1;
		} else if (clazz.isAssignableFrom(o2.getClass())) {
			return (T) o2;
		} else {
			throw new PolicyViolationException("Unexpected operators");
		}
	}


	/**
	 * Casts the specified configured operator value to a list.
	 *
	 * @param value The configured operator value. Must not be
	 *              {@code null}.
	 *
	 * @return The list.
	 *
	 * @throws PolicyViolationException If the cast failed.
	 */
	public static List<?> configuredOperatorValueToList(final Object value)
		throws PolicyViolationException {

		if (value instanceof List) {
			return (List<?>)value;
		}

		throw new PolicyViolationException("The configured operator value is not an array");
	}


	/**
	 * Returns {@code true} if the first argument is a subset of the
	 * second.
	 *
	 * @param c1 The first collection. Must not be {@code null}.
	 * @param c2 The second collection. Must not be {@code null}.
	 *
	 * @return {@code true} if the first argument is a subset of the
	 *         second.
	 */
	public static boolean isSubset(final Collection<?> c1, Collection<?> c2) {

		return c2.containsAll(c1);
	}


	/**
	 * Returns {@code true} if the first argument is a subset of the
	 * second.
	 *
	 * @param o1 The first argument. Must not be {@code null}.
	 * @param c2 The second argument. Must not be {@code null}.
	 *
	 * @return {@code true} if the first argument is a subset of the
	 *         second.
	 */
	public static boolean isSubset(final Object o1, final Collection<?> c2) {

		if (o1 instanceof Collection) {
			Collection<?> c1 = (Collection<?>)o1;
			return isSubset(c1, c2);
		} else {
			return false;
		}
	}


	/**
	 * Returns {@code true} if the first argument is a subset of the
	 * second.
	 *
	 * @param c1 The first argument. Must not be {@code null}.
	 * @param o2 The second argument. Must not be {@code null}.
	 *
	 * @return {@code true} if the first argument is a subset of the
	 *         second.
	 */
	public static boolean isSubset(final Collection<?> c1, final Object o2) {

		if (o2 instanceof Collection) {
			Collection<?> c2 = (Collection<?>)o2;
			return isSubset(c1, c2);
		} else {
			return false;
		}
	}


	/**
	 * Returns {@code true} if the first argument is a superset of the
	 * second.
	 *
	 * @param c1 The first collection. Must not be {@code null}.
	 * @param c2 The second collection. Must not be {@code null}.
	 *
	 * @return {@code true} if the first argument is a superset of the
	 *         second.
	 */
	public static boolean isSuperset(final Collection<?> c1, final Collection<?> c2) {

		return c1.containsAll(c2);
	}


	/**
	 * Returns {@code true} if the first argument is a superset of the
	 * second.
	 *
	 * @param o1 The first argument. Must not be {@code null}.
	 * @param c2 The second argument. Must not be {@code null}.
	 *
	 * @return {@code true} if the first argument is a superset of the
	 *         second.
	 */
	public static boolean isSuperset(final Object o1, final Collection<?> c2) {

		if (o1 instanceof Collection) {
			Collection<?> c1 = (Collection<?>)o1;
			return isSuperset(c1, c2);
		} else {
			return false;
		}
	}


	/**
	 * Prevents public instantiation.
	 */
	private Utils() {}
}
