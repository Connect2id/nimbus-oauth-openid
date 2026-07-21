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

package com.nimbusds.oauth2.sdk.util.date;


import com.nimbusds.jwt.util.DateUtils;
import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.TimeZone;

import static org.junit.jupiter.api.Assertions.*;


class DateWithTimeZoneOffsetTest {


        @Test
        void withUTC()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date);
                assertEquals(date, dtz.getDate());
                assertTrue(dtz.isUTC());
                assertEquals(0, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T16:19:43Z", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertTrue(dtz.isUTC());
                assertEquals(0, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withPositiveOffset()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, 3 * 60);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(3 * 60, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T19:19:43+03:00", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(3 * 60, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withPositiveOffsetMinutes()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, 3 * 60 + 30);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(3 * 60 + 30, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T19:49:43+03:30", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(3 * 60 + 30, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withPositiveOffsetMinutesOnly()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, 30);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(30, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T16:49:43+00:30", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(30, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withPositiveOffset10h()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, 10 * 60);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(10 * 60, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-02T02:19:43+10:00", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(10 * 60, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withNegativeOffset()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, -3 * 60);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-3 * 60, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T13:19:43-03:00", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-3 * 60, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withNegativeOffsetMinutes()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, -3 * 60 - 30);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-3 * 60 - 30, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T12:49:43-03:30", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-3 * 60 - 30, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withNegativeOffsetMinutesOnly()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, -30);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-30, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T15:49:43-00:30", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-30, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void withNegativeOffset10h()
                throws Exception {

                // 2019-11-01T16:19:43Z
                Date date = DateUtils.fromSecondsSinceEpoch(1572625183L);
                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, -10 * 60);
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-10 * 60, dtz.getTimeZoneOffsetMinutes());
                assertEquals("2019-11-01T06:19:43-10:00", dtz.toISO8601String());

                dtz = DateWithTimeZoneOffset.parseISO8601String(dtz.toISO8601String());
                assertEquals(date, dtz.getDate());
                assertFalse(dtz.isUTC());
                assertEquals(-10 * 60, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void parseUTCZ()
                throws Exception {

                DateWithTimeZoneOffset dtz = DateWithTimeZoneOffset.parseISO8601String("2019-11-01T16:19:43Z");
                assertEquals(DateUtils.fromSecondsSinceEpoch(1572625183L), dtz.getDate());
                assertTrue(dtz.isUTC());
                assertEquals(0, dtz.getTimeZoneOffsetMinutes());
        }


        @Test
        void parseWithHourTimezoneOffset()
                throws Exception {

                DateWithTimeZoneOffset dtz = DateWithTimeZoneOffset.parseISO8601String("2012-04-23T18:25:43+01");
                assertEquals(1335201943000L, dtz.getDate().getTime());
                assertFalse(dtz.isUTC());
                assertEquals(60, dtz.getTimeZoneOffsetMinutes());

                assertEquals("2012-04-23T18:25:43+01:00", new DateWithTimeZoneOffset(new Date(1335201943000L), 60).toISO8601String());
        }


        @Test
        void parseWithTimezoneOffsetNoColon()
                throws Exception {

                DateWithTimeZoneOffset dtz = DateWithTimeZoneOffset.parseISO8601String("2012-04-23T18:25:43+0100");
                assertEquals(1335201943000L, dtz.getDate().getTime());
                assertFalse(dtz.isUTC());
                assertEquals(60, dtz.getTimeZoneOffsetMinutes());

                assertEquals("2012-04-23T18:25:43+01:00", new DateWithTimeZoneOffset(new Date(1335201943000L), 60).toISO8601String());
        }


        @Test
        void parseWithMilliseconds()
                throws Exception {

                DateWithTimeZoneOffset dtz = DateWithTimeZoneOffset.parseISO8601String("2012-04-23T18:25:43.511+01:00");
                assertEquals(1335201943511L, dtz.getDate().getTime());
                assertFalse(dtz.isUTC());
                assertEquals(60, dtz.getTimeZoneOffsetMinutes());

                assertEquals("2012-04-23T18:25:43+01:00", new DateWithTimeZoneOffset(new Date(1335201943511L), 60).toISO8601String());
        }


        @Test
        void parseWithMinutesOnly()
                throws Exception {

                DateWithTimeZoneOffset dtz = DateWithTimeZoneOffset.parseISO8601String("2012-04-23T18:25Z");
                assertEquals(1335205500000L, dtz.getDate().getTime());
                assertTrue(dtz.isUTC());
                assertEquals(0, dtz.getTimeZoneOffsetMinutes());

                assertEquals("2012-04-23T18:25:00Z", new DateWithTimeZoneOffset(new Date(1335205500000L)).toISO8601String());
        }


        @Test
        void constructorWithTimezoneArg() {

                Date date = new Date(1575494059423L);
                TimeZone tz = TimeZone.getTimeZone("CET");

                DateWithTimeZoneOffset dtz = new DateWithTimeZoneOffset(date, tz);
                assertEquals("2019-12-04T22:14:19+01:00", dtz.toISO8601String());
        }
}
