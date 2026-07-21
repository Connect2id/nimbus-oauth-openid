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

package com.nimbusds.openid.connect.sdk;


import com.nimbusds.oauth2.sdk.ResponseType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.fail;


/**
 * Tests the OIDC response type validator.
 */
class OIDCResponseTypeValidatorTest {


        @Test
        void pass() {

                ResponseType rt = new ResponseType();
                rt.add(ResponseType.Value.CODE);

                OIDCResponseTypeValidator.validate(rt);
        }


        @Test
        void emptyResponseType() {

                ResponseType rt = new ResponseType();

                try {
                        OIDCResponseTypeValidator.validate(rt);

                        fail("Failed to raise exception");
                } catch (IllegalArgumentException e) {
                        // ok
                }
        }


        @Test
        void tokenOnlyResponseType() {

                ResponseType rt = new ResponseType();
                rt.add(ResponseType.Value.TOKEN);

                try {
                        OIDCResponseTypeValidator.validate(rt);

                        fail("Failed to raise exception");
                } catch (IllegalArgumentException e) {
                        // ok
                }
        }


        @Test
        void unsupportedResponseType() {

                ResponseType rt = new ResponseType();
                rt.add(new ResponseType.Value("abc"));

                try {
                        OIDCResponseTypeValidator.validate(rt);

                        fail("Failed to raise exception");
                } catch (IllegalArgumentException e) {
                        // ok
                }
        }


        @Test
        void codeTokenIDTokenResponseType() {

                ResponseType rt = new ResponseType();
                rt.add(ResponseType.Value.CODE);
                rt.add(ResponseType.Value.TOKEN);
                rt.add(OIDCResponseTypeValue.ID_TOKEN);

                OIDCResponseTypeValidator.validate(rt);
        }
}