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

package com.nimbusds.oauth2.sdk.id;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Objects;


/**
 * Issuer identifier.
 * <p>Valid issuer identifiers are URIs with "https" schema and no query or
 * fragment component.
 */
@Immutable
public final class Issuer extends Identifier {


        private static final long serialVersionUID = -8033463330193076151L;


        /**
         * Checks if the specified string represents a valid issuer identifier. This method is
         * {@code null}-safe.
         *
         * @param value The issuer string.
         *
         * @return {@code true} if the string represents a valid issuer identifier, else
         * {@code false}.
         */
        public static boolean isValid(final String value) {

                if (value == null) {
                        return false;
                }

                try {
                        return isValid(new URI(value));

                } catch (URISyntaxException e) {

                        return false;
                }
        }


        /**
         * Checks if the specified issuer is a valid identifier. This method is {@code null}-safe.
         *
         * @param value The issuer.
         *
         * @return {@code true} if the value is a valid identifier, else {@code false}.
         */
        public static boolean isValid(final Issuer value) {

                if (value == null) {
                        return false;
                }

                try {
                        return isValid(new URI(value.getValue()));

                } catch (URISyntaxException e) {

                        return false;
                }
        }


        /**
         * Checks if the specified URI represents a valid issuer identifier. This method is
         * {@code null}-safe.
         *
         * @param value The URI.
         *
         * @return {@code true} if the values represents a valid issuer identifier, else
         * {@code false}.
         */
        public static boolean isValid(final URI value) {

                if (value == null) {
                        return false;
                }

                if (value.getScheme() == null || !value.getScheme().equalsIgnoreCase("https")) {
                        return false;
                }

                if (value.getRawQuery() != null) {
                        return false;
                }

                return value.getRawFragment() == null;

        }


        /**
         * Creates a new issuer identifier with the specified value.
         *
         * @param value The issuer identifier value. Must not be {@code null} or blank string.
         */
        public Issuer(final String value) {

                super(value);
        }


        /**
         * Creates a new issuer identifier with the specified URI value.
         *
         * @param value The URI value. Must not be {@code null}.
         */
        public Issuer(final URI value) {

                super(value.toString());
        }


        /**
         * Creates a new issuer identifier with the specified value.
         *
         * @param value The value. Must not be {@code null}.
         */
        public Issuer(final Identifier value) {

                super(value.getValue());
        }


        /**
         * Checks if this issuer is a valid identifier. This method is {@code null}-safe.
         *
         * @return {@code true} if the value is a valid identifier, else {@code false}.
         */
        public boolean isValid() {

                return Issuer.isValid(this);
        }


        @Override
        public boolean equals(final Object object) {
                if (this == object) {
                        return true;
                }
                if (object == null || getClass() != object.getClass()) {
                        return false;
                }

                Issuer other = (Issuer)object;
                return Objects.equals(this.getValue(), other.getValue());
        }


        @Override
        public int hashCode() {
                return Objects.hash(getValue());
        }


        // Strip trailing slashes for equality check (no regex)
        static String stripTrailingSlashes(final String s) {
                int end = s.length();
                while (end > 0 && s.charAt(end - 1) == '/') {
                        end--;
                }
                return (end == s.length()) ? s : s.substring(0, end);
        }


        /**
         * Compares this issuer's URI to another issuer's URI, ignoring any trailing slashes. If
         * either issuer is {@link #isValid() invalid} this method falls back to the regular
         * {@link #equals(Object)} method.
         *
         * @param other The other issuer, if {@code null} this method returns {@code false}.
         *
         * @return {@code true} if the URIs are equal, ignoring any trailing slashes, else
         * {@code false}.
         */
        public boolean equalsIgnoreTrailingSlash(final Issuer other) {

                if (other == null) {
                        return false;
                }

                if (!isValid() || !other.isValid()) {
                        // Issuer not URI or otherwise invalid, fall back to
                        // regular equals method
                        return equals(other);
                }
                // Strip trailing slash for equality check
                try {
                        final URI thisURI = URI.create(stripTrailingSlashes(this.toString()));
                        final URI otherURI = URI.create(stripTrailingSlashes(other.toString()));
                        return thisURI.equals(otherURI);
                } catch (IllegalArgumentException e) {
                        // Fall back to regular equals if URI creation fails
                        return equals(other);
                }
        }


        /**
         * Parses an issuer from the specified string.
         *
         * @param s The string.
         *
         * @return The issuer.
         *
         * @throws ParseException If parsing failed due to a {@code null} or blank string.
         */
        public static Issuer parse(final String s)
                throws ParseException {

                try {
                        return new Issuer(s);
                } catch (IllegalArgumentException e) {
                        throw new ParseException(e.getMessage());
                }
        }


        /**
         * Parses an issuer from the specified string.
         *
         * @param s The string.
         *
         * @return The issuer, {@code null} if the string is {@code null} or blank.
         */
        public static Issuer parseOptional(final String s) {

                return StringUtils.isNotBlank(s) ? new Issuer(s) : null;
        }
}