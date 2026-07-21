package com.nimbusds.oauth2.sdk.ciba;


import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;


class CIBARequestAcknowledgementTest {


        private static final AuthRequestID AUTH_REQUEST_ID = new AuthRequestID();


        @Test
        void defaultMinWaitIntervalConstant() {

                assertEquals(5, CIBARequestAcknowledgement.DEFAULT_MIN_WAIT_INTERVAL);
        }


        @Test
        void lifeCycleNoMinWaitInterval()
                throws Exception {

                int expiresIn = 10;

                CIBARequestAcknowledgement response = new CIBARequestAcknowledgement(
                        AUTH_REQUEST_ID,
                        expiresIn,
                        null);

                assertTrue(response.indicatesSuccess());
                assertEquals(AUTH_REQUEST_ID, response.getAuthRequestID());
                assertEquals(expiresIn, response.getExpiresIn());
                assertNull(response.getMinWaitInterval());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());
                assertEquals("no-store", httpResponse.getCacheControl());
                assertEquals("no-cache", httpResponse.getPragma());
                assertEquals(3, httpResponse.getHeaderMap().size());
                assertEquals(response.toJSONObject().toJSONString(), httpResponse.getContentAsJSONObject().toJSONString());

                response = CIBARequestAcknowledgement.parse(httpResponse);

                assertTrue(response.indicatesSuccess());
                assertEquals(AUTH_REQUEST_ID, response.getAuthRequestID());
                assertEquals(expiresIn, response.getExpiresIn());
                assertNull(response.getMinWaitInterval());
        }


        @Test
        void lifeCycleWithMinWaitInterval()
                throws Exception {

                int expiresIn = 10;

                CIBARequestAcknowledgement response = new CIBARequestAcknowledgement(
                        AUTH_REQUEST_ID,
                        expiresIn,
                        5);

                assertTrue(response.indicatesSuccess());
                assertEquals(AUTH_REQUEST_ID, response.getAuthRequestID());
                assertEquals(expiresIn, response.getExpiresIn());
                assertEquals(5, response.getMinWaitInterval().intValue());

                HTTPResponse httpResponse = response.toHTTPResponse();
                assertEquals(200, httpResponse.getStatusCode());
                assertEquals(ContentType.APPLICATION_JSON, httpResponse.getEntityContentType());
                assertEquals("no-store", httpResponse.getCacheControl());
                assertEquals("no-cache", httpResponse.getPragma());
                assertEquals(3, httpResponse.getHeaderMap().size());
                assertEquals(response.toJSONObject().toJSONString(), httpResponse.getContentAsJSONObject().toJSONString());

                response = CIBARequestAcknowledgement.parse(httpResponse);

                assertTrue(response.indicatesSuccess());
                assertEquals(AUTH_REQUEST_ID, response.getAuthRequestID());
                assertEquals(expiresIn, response.getExpiresIn());
                assertEquals(5, response.getMinWaitInterval().intValue());
        }


        @Test
        void constructorRejectZeroMinWaitInterval() {

                IllegalArgumentException exception = null;

                try {
                        new CIBARequestAcknowledgement(
                                AUTH_REQUEST_ID,
                                10,
                                0);
                        fail();
                } catch (IllegalArgumentException e) {
                        exception = e;
                }

                assertEquals("The interval must be a positive integer", exception.getMessage());
        }


        @Test
        void constructorRejectNegativeMinWaitInterval() {

                IllegalArgumentException exception = null;

                try {
                        new CIBARequestAcknowledgement(
                                AUTH_REQUEST_ID,
                                10,
                                -1);
                        fail();
                } catch (IllegalArgumentException e) {
                        exception = e;
                }

                assertEquals("The interval must be a positive integer", exception.getMessage());
        }


        @Test
        void parseNot200() {

                try {
                        CIBARequestAcknowledgement.parse(new HTTPResponse(400));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Unexpected HTTP status code 400, must be [200]", e.getMessage());
                }
        }


        @Test
        void parseMissingContentType() {

                try {
                        CIBARequestAcknowledgement.parse(new HTTPResponse(200));
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing HTTP Content-Type header", e.getMessage());
                }
        }


        @Test
        void parseUnexpectedContentType() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_URLENCODED);

                try {
                        CIBARequestAcknowledgement.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The HTTP Content-Type header must be application/json or have the +json suffix, received application/x-www-form-urlencoded", e.getMessage());
                }
        }


        @Test
        void parseEntityNotJSONObject() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);
                httpResponse.setContent("[]");

                try {
                        CIBARequestAcknowledgement.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The JSON entity is not an object", e.getMessage());
                }
        }


        @Test
        void parseMissingAuthReqID() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("expires_in", 10);

                httpResponse.setContent(jsonObject.toJSONString());

                try {
                        CIBARequestAcknowledgement.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key auth_req_id", e.getMessage());
                }
        }


        @Test
        void parseMissingExpiresIn() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("auth_req_id", "eu9uuk3Ahjohden0ooPeifahghietai0");

                httpResponse.setContent(jsonObject.toJSONString());

                try {
                        CIBARequestAcknowledgement.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("Missing JSON object member with key expires_in", e.getMessage());
                }
        }


        @Test
        void parseNegativeInterval() {

                HTTPResponse httpResponse = new HTTPResponse(200);
                httpResponse.setEntityContentType(ContentType.APPLICATION_JSON);

                JSONObject jsonObject = new JSONObject();
                jsonObject.put("auth_req_id", "eu9uuk3Ahjohden0ooPeifahghietai0");
                jsonObject.put("expires_in", 30);
                jsonObject.put("interval", -1);

                httpResponse.setContent(jsonObject.toJSONString());

                try {
                        CIBARequestAcknowledgement.parse(httpResponse);
                        fail();
                } catch (ParseException e) {
                        assertEquals("The interval parameter must be a positive integer", e.getMessage());
                }
        }
}