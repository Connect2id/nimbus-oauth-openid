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

package com.nimbusds.oauth2.sdk.util;


import java.net.URI;
import java.util.Collection;
import java.util.Map;
import java.util.Set;

import net.minidev.json.JSONObject;

import com.nimbusds.langtag.LangTag;


/**
 * Utilities for JSON object members and claims with an optional language tag,
 * of the form {@code name#langTag} (for example {@code name#de-DE}).
 *
 * <p>Composing such a key with {@link #format} is the inverse of
 * {@link com.nimbusds.langtag.LangTagUtils#strip}, which removes the language
 * tag from a key.
 */
public final class LangTagKeyUtils {


	/**
	 * Composes a JSON object member or claim name with an optional language
	 * tag.
	 *
	 * @param name    The base name. Must not be {@code null}.
	 * @param langTag The language tag, {@code null} if not specified.
	 *
	 * @return The base name if the language tag is {@code null}, else the
	 *         name with the language tag appended as {@code name#langTag}.
	 */
	public static String format(final String name, final LangTag langTag) {

		return langTag == null ? name : name + "#" + langTag;
	}


	/**
	 * Puts the specified language-tagged entries into a JSON object. Each
	 * entry is stored under its {@link #format composed name}. Entries with
	 * a {@code null} value are skipped; {@link URI} values are serialised
	 * with {@link URI#toString()}.
	 *
	 * @param jsonObject    The JSON object. Must not be {@code null}.
	 * @param parameterName The base parameter name. Must not be
	 *                      {@code null}.
	 * @param entries       The language-tagged entries. Must not be
	 *                      {@code null}.
	 */
	public static void putLangTaggedEntries(final JSONObject jsonObject,
						final String parameterName,
						final Map<LangTag, ?> entries) {

		for (Map.Entry<LangTag, ?> entry: entries.entrySet()) {
			Object value = entry.getValue();
			if (value == null) {
				continue;
			}
			if (value instanceof URI) {
				value = value.toString();
			}
			jsonObject.put(format(parameterName, entry.getKey()), value);
		}
	}


	/**
	 * Removes the JSON object member with the specified base name and
	 * optional language tag.
	 *
	 * @param jsonObject The JSON object. Must not be {@code null}.
	 * @param name       The base member name. Must not be {@code null}.
	 * @param langTag    The language tag, {@code null} if none.
	 */
	public static void remove(final JSONObject jsonObject,
				  final String name,
				  final LangTag langTag) {

		jsonObject.remove(format(name, langTag));
	}


	/**
	 * Returns whether the specified JSON object member name is a registered
	 * parameter name, including language-tagged variants
	 * ({@code name#langTag}) of the parameters that support them.
	 *
	 * @param name                       The member name. Must not be
	 *                                   {@code null}.
	 * @param registeredParameterNames   The registered parameter names.
	 *                                   Must not be {@code null}.
	 * @param langTaggableParameterNames The base names of the parameters
	 *                                   that support a language tag. Must
	 *                                   not be {@code null}.
	 *
	 * @return {@code true} if registered, else {@code false}.
	 */
	public static boolean isRegisteredParameterName(final String name,
							final Set<String> registeredParameterNames,
							final Collection<String> langTaggableParameterNames) {

		if (registeredParameterNames.contains(name)) {
			return true;
		}
		for (String parameterName: langTaggableParameterNames) {
			if (name.startsWith(parameterName + "#")) {
				return true;
			}
		}
		return false;
	}


	/**
	 * Prevents public instantiation.
	 */
	private LangTagKeyUtils() {
	}
}
