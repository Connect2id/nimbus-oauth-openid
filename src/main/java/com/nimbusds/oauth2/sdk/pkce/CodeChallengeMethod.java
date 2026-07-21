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

package com.nimbusds.oauth2.sdk.pkce;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import net.jcip.annotations.Immutable;


/**
 * Method that was used to derive an authorisation code challenge.
 * <p>Related specifications:
 * <ul>
 *     <li>Proof Key for Code Exchange by OAuth Public Clients (RFC 7636)
 * </ul>
 */
@Immutable
public final class CodeChallengeMethod extends Identifier {


        private static final long serialVersionUID = -8125202768444965372L;


        /**
         * Plain code challenge method.
         */
        public static final CodeChallengeMethod PLAIN = new CodeChallengeMethod("plain");


        /**
         * SHA-256 code challenge method.
         */
        public static final CodeChallengeMethod S256 = new CodeChallengeMethod("S256");


        /**
         * Gets the default code challenge method.
         *
         * @return {@link #PLAIN}
         */
        public static CodeChallengeMethod getDefault() {

                return PLAIN;
        }


        /**
         * Creates a new code challenge method.
         *
         * @param value The code challenge method value. Must not be {@code null} or empty string.
         */
        public CodeChallengeMethod(final String value) {

                super(value);
        }


        /**
         * Parses a code challenge method from the specified string.
         *
         * @param s The string.
         *
         * @return The code challenge method.
         *
         * @throws ParseException If parsing failed due to a {@code null} or blank string.
         */
        public static CodeChallengeMethod parse(final String s)
                throws ParseException {

                if (PLAIN.getValue().equals(s)) {
                        return PLAIN;
                } else if (S256.getValue().equals(s)) {
                        return S256;
                } else {
                        try {
                                return new CodeChallengeMethod(s);
                        } catch (IllegalArgumentException e) {
                                throw new ParseException("Illegal code challenge method: " + e.getMessage());
                        }
                }
        }


        /**
         * Parses a code challenge method from the specified string.
         *
         * @param s The string.
         *
         * @return The code challenge method, {@code null} if the string is {@code null} or blank.
         */
        public static CodeChallengeMethod parseOptional(final String s) {

                try {
                        return parse(s);
                } catch (ParseException e) {
                        return null;
                }
        }


        @Override
        public boolean equals(final Object object) {

                return object instanceof CodeChallengeMethod &&
                        this.toString().equals(object.toString());
        }
}
