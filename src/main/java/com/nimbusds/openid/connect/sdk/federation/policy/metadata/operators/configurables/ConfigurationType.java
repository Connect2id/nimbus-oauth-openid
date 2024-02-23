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

package com.nimbusds.openid.connect.sdk.federation.policy.metadata.operators.configurables;


import net.minidev.json.JSONObject;

import java.util.List;

/**
 * Enumeration of the JSON types for configuring metadata parameter policy
 * operators.
 */
public enum ConfigurationType {


	/**
	 * {@code true} / {@code false}.
	 */
	BOOLEAN,


	/**
	 * Number.
	 */
	NUMBER,


	/**
	 * String.
	 */
	STRING,


	/**
	 * {@code null}.
	 */
	NULL,


	/**
	 * Object.
	 */
	OBJECT,


	/**
	 * Array.
	 */
	ARRAY,


	/**
	 * Array of strings.
	 */
	STRING_ARRAY,


	/**
	 * Array of numbers.
	 */
	NUMBER_ARRAY,


	/**
	 * Array of JSON objects.
	 */
	OBJECT_ARRAY;


	public static ConfigurationType infer(final Object o) {

		if (o == null) {
			return NULL;
		}

		if (o instanceof Boolean) {
			return BOOLEAN;
		}

		if (o instanceof Number) {
			return NUMBER;
		}

		if (o instanceof String) {
			return STRING;
		}

		if (o instanceof JSONObject) {
			return OBJECT;
		}

		if (o instanceof List) {

			int stringCount = 0;
			int numberCount = 0;
			int objectCount = 0;
			int otherCount = 0;

			for (Object item: (List<?>)o) {
				if (item instanceof String) {
					stringCount++;
				} else if (item instanceof Number) {
					numberCount++;
				} else if (item instanceof JSONObject) {
					objectCount++;
				} else {
					otherCount++;
				}
			}

			if (stringCount > 0 && numberCount == 0 && objectCount == 0 && otherCount == 0) {
				return STRING_ARRAY;
			}

			if (stringCount == 0 && numberCount > 0 && objectCount == 0 && otherCount == 0) {
				return NUMBER_ARRAY;
			}

			if (stringCount == 0 && numberCount == 0 && objectCount > 0 && otherCount == 0) {
				return OBJECT_ARRAY;
			}

			if (objectCount == 0) {
				return ARRAY;
			}

			return null;
		}

		return null;
	}
}
