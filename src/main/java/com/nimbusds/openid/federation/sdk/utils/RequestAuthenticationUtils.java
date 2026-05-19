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

package com.nimbusds.openid.federation.sdk.utils;


import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.util.MultivaluedMapUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;

import java.util.List;
import java.util.Map;

/**
 * OpenID Federation request authentication utilities.
 *
 * <p>Related specifications:
 * <ul>
 *     <li>OpenID Connect Federation 1.0, section 8.8.
 *</ul>
 */
public final class RequestAuthenticationUtils {


        /**
         * Parses an optional {@code private_key_jwt} authentication from the
         * specified form parameters.
         *
         * @param formParams The form parameters. Must not be {@code null}.
         *
         * @return The {@code private_key_jwt} authentication, {@code null} if
         *         none.
         *
         * @throws ParseException If parsing failed.
         */
        public static PrivateKeyJWT parsePrivateKeyJWT(final Map<String, List<String>> formParams)
                throws ParseException {

                if (PrivateKeyJWT.CLIENT_ASSERTION_TYPE.equals(MultivaluedMapUtils.getFirstValue(formParams, "client_assertion_type"))) {
                        String clientAssertion = MultivaluedMapUtils.getFirstValue(formParams, "client_assertion");
                        if (StringUtils.isBlank(clientAssertion)) {
                                throw new ParseException("Missing client_assertion");
                        }
                        return PrivateKeyJWT.parse(formParams);
                }
                return null;
        }


        private RequestAuthenticationUtils() {}
}
