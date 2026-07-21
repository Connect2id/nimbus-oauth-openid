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


import net.jcip.annotations.Immutable;

import java.io.Serializable;
import java.util.Objects;


/**
 * Pair of non-null objects.
 */
@Immutable
public final class Pair<L, R> implements Serializable {


        private static final long serialVersionUID = -7133723890887976347L;


        private final L left;


        private final R right;


        /**
         * Creates a new pair.
         *
         * @param left  The left object. Must not be {@code null}.
         * @param right The right object. Must not be {@code null}.
         */
        public Pair(final L left, final R right) {
                this.left = Objects.requireNonNull(left);
                this.right = Objects.requireNonNull(right);
        }


        /**
         * Returns the left object.
         *
         * @return The left object.
         */
        public L getLeft() {
                return left;
        }


        /**
         * Returns the right object.
         *
         * @return The right object.
         */
        public R getRight() {
                return right;
        }


        @Override
        public boolean equals(Object o) {
                if (this == o) {
                        return true;
                }
                if (!(o instanceof Pair)) {
                        return false;
                }
                Pair<?, ?> pair = (Pair<?, ?>)o;
                // Equality is bidirectional
                return
                        Objects.equals(getLeft(), pair.getLeft()) && Objects.equals(getRight(), pair.getRight())
                                ||
                                Objects.equals(getRight(), pair.getLeft()) && Objects.equals(getLeft(), pair.getRight())
                        ;
        }


        @Override
        public int hashCode() {
                // Hash is bidirectional, hash in reproducible order
                int leftHash = Objects.hash(getLeft());
                int rightHash = Objects.hash(getRight());
                if (leftHash > rightHash) {
                        return Objects.hash(getLeft(), getRight());
                } else {
                        return Objects.hash(getRight(), getLeft());
                }
        }


        @Override
        public String toString() {
                String sb = "{" + left +
                        "," + right +
                        '}';
                return sb;
        }
}
