package com.nimbusds.oauth2.sdk.token;


import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.*;


class TokenTypeURITest {


        @Test
        void constants() {

                assertEquals(URI.create("urn:ietf:params:oauth:token-type:access_token"), TokenTypeURI.ACCESS_TOKEN.getURI());
                assertEquals(URI.create("urn:ietf:params:oauth:token-type:refresh_token"), TokenTypeURI.REFRESH_TOKEN.getURI());
                assertEquals(URI.create("urn:ietf:params:oauth:token-type:saml1"), TokenTypeURI.SAML1.getURI());
                assertEquals(URI.create("urn:ietf:params:oauth:token-type:saml2"), TokenTypeURI.SAML2.getURI());
                assertEquals(URI.create("urn:ietf:params:oauth:token-type:jwt"), TokenTypeURI.JWT.getURI());
                assertEquals(URI.create("urn:ietf:params:oauth:token-type:id_token"), TokenTypeURI.ID_TOKEN.getURI());
                assertEquals(URI.create("urn:openid:params:token-type:device-secret"), TokenTypeURI.DEVICE_SECRET.getURI());
        }


        @Test
        void testToString() {

                assertEquals("urn:ietf:params:oauth:token-type:access_token", TokenTypeURI.ACCESS_TOKEN.toString());
        }


        @Test
        void parseKnownUri()
                throws Exception {

                TokenTypeURI tokenTypeURI1 = TokenTypeURI.parse("urn:ietf:params:oauth:token-type:access_token");
                TokenTypeURI tokenTypeURI2 = TokenTypeURI.parse("urn:ietf:params:oauth:token-type:access_token");

                assertEquals(tokenTypeURI1, tokenTypeURI2);
                assertEquals(tokenTypeURI1.hashCode(), tokenTypeURI2.hashCode());
        }


        @Test
        void parseUnknownUri()
                throws Exception {

                TokenTypeURI tokenTypeURI1 = TokenTypeURI.parse("urn:ietf:params:oauth:token-type:unknown_token");
                TokenTypeURI tokenTypeURI2 = TokenTypeURI.parse("urn:ietf:params:oauth:token-type:unknown_token");

                assertEquals(tokenTypeURI1, tokenTypeURI2);
                assertEquals(tokenTypeURI1.hashCode(), tokenTypeURI2.hashCode());
        }


        @Test
        void parseNullUri() {
                try {
                        TokenTypeURI.parse(null);
                        fail();
                } catch (Exception e) {
                        assertInstanceOf(IllegalArgumentException.class, e);
                        assertEquals("The URI value must not be null", e.getMessage());
                }
        }


        @Test
        void parseIllegalUri() {
                try {
                        TokenTypeURI.parse("a b");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Illegal token type URI: a b", e.getMessage());
                }
        }
}