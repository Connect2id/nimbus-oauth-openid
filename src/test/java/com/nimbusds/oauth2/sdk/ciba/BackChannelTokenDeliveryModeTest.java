package com.nimbusds.oauth2.sdk.ciba;

import com.nimbusds.oauth2.sdk.ParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;


class BackChannelTokenDeliveryModeTest {


        @Test
        void parse()
                throws Exception {

                BackChannelTokenDeliveryMode mode = BackChannelTokenDeliveryMode.parse("poll");
                assertEquals(BackChannelTokenDeliveryMode.POLL, mode);

                mode = BackChannelTokenDeliveryMode.parse("ping");
                assertEquals(BackChannelTokenDeliveryMode.PING, mode);

                mode = BackChannelTokenDeliveryMode.parse("push");
                assertEquals(BackChannelTokenDeliveryMode.PUSH, mode);
        }


        @Test
        void parseIllegal() {

                try {
                        BackChannelTokenDeliveryMode.parse("asd");
                        fail();
                } catch (ParseException e) {
                        assertEquals("Invalid CIBA token delivery mode: asd", e.getMessage());
                }
        }
}
