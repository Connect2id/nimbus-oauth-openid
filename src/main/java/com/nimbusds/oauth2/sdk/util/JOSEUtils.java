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

package com.nimbusds.oauth2.sdk.util;


import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JWSAlgorithm;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;


/**
 * Javascript Object Signing and Encryption (JOSE) utilities.
 */
public final class JOSEUtils {


        /**
         * Returns {@code true} if the specified collection of JWS algorithms
         * contains the {@code none} algorithm.
         *
         * @param jwsAlgs The JWS algorithms to check. May be {@code null}.
         *
         * @return {@code true} if the collection contains the {@code none}
         *         algorithm, else {@code false}.
         */
        public static boolean containsNoneJWSAlg(final Collection<JWSAlgorithm> jwsAlgs) {
                if (jwsAlgs == null)
                        return false;
                for (JWSAlgorithm alg : jwsAlgs) {
                        if (alg == null)
                                continue;
                        if (alg.equals(JWSAlgorithm.NONE))
                                return true;
                }
                return false;
        }


        /**
         * Ensures that the specified collection of JWS algorithms does not
         * contain the {@code none} algorithm.
         *
         * @param jwsAlgs The JWS algorithms to check. May be {@code null}.
         *
         * @throws IllegalArgumentException If the collection contains the
         *                                  {@code none} algorithm.
         */
        public static void ensureNoNoneJWSAlg(final Collection<JWSAlgorithm> jwsAlgs) {

                if (containsNoneJWSAlg(jwsAlgs))
                        throw new IllegalArgumentException("JWS algorithm must not be none");
        }


        /**
         * Returns a string list representation of the specified JOSE algorithm
         * collection.
         *
         * @param algs The JOSE algorithm collection, {@code null} if not
         *             specified.
         *
         * @return The string list representation, {@code null} if not
         *         specified.
         */
        public static <T extends Algorithm> List<String> toStringList(final Collection<T> algs) {

                if (algs == null) {
                        return null;
                }

                List<String> list = new ArrayList<>(algs.size());
                for (T alg : algs) {
                        if (alg != null) {
                                list.add(alg.getName());
                        }
                }
                return list;
        }


        /**
         * Prevent public instantiation.
         */
        private JOSEUtils() { }
}
