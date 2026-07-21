package com.nimbusds.oauth2.sdk.dpop;


import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import com.nimbusds.oauth2.sdk.id.JWTID;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.DPoPAccessToken;
import com.nimbusds.openid.connect.sdk.Nonce;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


class DPoPUtilsTest {


        static final JWTID JTI = new JWTID(96 / 8);


        static final String HTM = "POST";


        static final URI HTU = URI.create("https://c2id.com/token");


        static final Date IAT = DateUtils.fromSecondsSinceEpoch(3600);


        static final AccessToken ACCESS_TOKEN = new DPoPAccessToken("yie8voch8sae7Uroo4iejah8pohju8sh");


        static final Nonce NONCE = new Nonce();


        @Test
        void computeAccessTokenHash()
                throws Exception {

                Base64URL hash = DPoPUtils.computeSHA256(ACCESS_TOKEN);

                assertEquals(256 / 8, hash.decode().length);

                byte[] hashBytes = MessageDigest.getInstance("SHA-256").digest(ACCESS_TOKEN.getValue().getBytes(StandardCharsets.UTF_8));
                assertEquals(hash, Base64URL.encode(hashBytes));
        }


        @Test
        void createClaimsSet()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = DPoPUtils.createJWTClaimsSet(
                        JTI,
                        HTM,
                        HTU,
                        IAT,
                        null,
                        null
                );

                assertEquals(JTI.getValue(), jwtClaimsSet.getJWTID());
                assertEquals(HTM, jwtClaimsSet.getStringClaim("htm"));
                assertEquals(HTU, jwtClaimsSet.getURIClaim("htu"));
                assertEquals(IAT, jwtClaimsSet.getIssueTime());

                assertEquals(4, jwtClaimsSet.getClaims().size());
        }


        @Test
        void createClaimsSetDeprecated()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = DPoPUtils.createJWTClaimsSet(
                        JTI,
                        HTM,
                        HTU,
                        IAT,
                        null
                );

                assertEquals(JTI.getValue(), jwtClaimsSet.getJWTID());
                assertEquals(HTM, jwtClaimsSet.getStringClaim("htm"));
                assertEquals(HTU, jwtClaimsSet.getURIClaim("htu"));
                assertEquals(IAT, jwtClaimsSet.getIssueTime());

                assertEquals(4, jwtClaimsSet.getClaims().size());
        }


        @Test
        void createClaimsSetWithAccessTokenHash()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = DPoPUtils.createJWTClaimsSet(
                        JTI,
                        HTM,
                        HTU,
                        IAT,
                        ACCESS_TOKEN,
                        null
                );

                assertEquals(JTI.getValue(), jwtClaimsSet.getJWTID());
                assertEquals(HTM, jwtClaimsSet.getStringClaim("htm"));
                assertEquals(HTU, jwtClaimsSet.getURIClaim("htu"));
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(DPoPUtils.computeSHA256(ACCESS_TOKEN).toString(), jwtClaimsSet.getStringClaim("ath"));

                assertEquals(5, jwtClaimsSet.getClaims().size());
        }


        @Test
        void createClaimsSetWithAccessTokenHashWithNonce()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = DPoPUtils.createJWTClaimsSet(
                        JTI,
                        HTM,
                        HTU,
                        IAT,
                        ACCESS_TOKEN,
                        NONCE
                );

                assertEquals(JTI.getValue(), jwtClaimsSet.getJWTID());
                assertEquals(HTM, jwtClaimsSet.getStringClaim("htm"));
                assertEquals(HTU, jwtClaimsSet.getURIClaim("htu"));
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(DPoPUtils.computeSHA256(ACCESS_TOKEN).toString(), jwtClaimsSet.getStringClaim("ath"));
                assertEquals(NONCE.getValue(), jwtClaimsSet.getStringClaim("nonce"));

                assertEquals(6, jwtClaimsSet.getClaims().size());
        }


        @Test
        void createClaimsSetWithNonce()
                throws Exception {

                JWTClaimsSet jwtClaimsSet = DPoPUtils.createJWTClaimsSet(
                        JTI,
                        HTM,
                        HTU,
                        IAT,
                        null,
                        NONCE
                );
                assertEquals(JTI.getValue(), jwtClaimsSet.getJWTID());
                assertEquals(HTM, jwtClaimsSet.getStringClaim("htm"));
                assertEquals(HTU, jwtClaimsSet.getURIClaim("htu"));
                assertEquals(IAT, jwtClaimsSet.getIssueTime());
                assertEquals(NONCE.getValue(), jwtClaimsSet.getStringClaim("nonce"));

                assertEquals(5, jwtClaimsSet.getClaims().size());
        }


        @Test
        void createClaimsSetJtiNull()
                throws Exception {

                try {
                        DPoPUtils.createJWTClaimsSet(
                                null,
                                HTM,
                                HTU,
                                IAT,
                                null
                        );
                        fail();
                } catch (NullPointerException e) {
                        // ok
                }
        }


        @Test
        void createClaimsSetHtmNull()
                throws Exception {

                try {
                        DPoPUtils.createJWTClaimsSet(
                                JTI,
                                null,
                                HTU,
                                IAT,
                                null
                        );
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The HTTP method (htu) is required", e.getMessage());
                }
        }


        @Test
        void createClaimsSetHtuNull()
                throws Exception {

                try {
                        DPoPUtils.createJWTClaimsSet(
                                JTI,
                                HTM,
                                null,
                                IAT,
                                null
                        );
                        fail();
                } catch (NullPointerException e) {
                        // ok
                }
        }


        @Test
        void createClaimsSetHtuQueryString()
                throws Exception {

                try {
                        DPoPUtils.createJWTClaimsSet(
                                JTI,
                                HTM,
                                URI.create(HTU + "?query"),
                                IAT,
                                null
                        );
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The HTTP URI (htu) must not have a query", e.getMessage());
                }
        }


        @Test
        void createClaimsSetHtuFragmentString()
                throws Exception {

                try {
                        DPoPUtils.createJWTClaimsSet(
                                JTI,
                                HTM,
                                URI.create(HTU + "#fragment"),
                                IAT,
                                null
                        );
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The HTTP URI (htu) must not have a fragment", e.getMessage());
                }
        }


        @Test
        void createClaimsSetIatNull()
                throws Exception {

                try {
                        DPoPUtils.createJWTClaimsSet(
                                JTI,
                                HTM,
                                HTU,
                                null,
                                null
                        );
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The issue time (iat) is required", e.getMessage());
                }
        }
}
