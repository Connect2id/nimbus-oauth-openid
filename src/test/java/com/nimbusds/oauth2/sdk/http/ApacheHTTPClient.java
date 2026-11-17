/*
 * oauth2-oidc-sdk
 *
 * Copyright 2012-2023, Connect2id Ltd and contributors.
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

package com.nimbusds.oauth2.sdk.http;

import com.nimbusds.oauth2.sdk.util.CollectionUtils;
import com.nimbusds.oauth2.sdk.util.StringUtils;
import net.jcip.annotations.ThreadSafe;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.ParseException;
import org.apache.hc.core5.http.io.entity.ByteArrayEntity;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.support.ClassicRequestBuilder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;


@ThreadSafe
public class ApacheHTTPClient implements HTTPRequestSender {


        private final CloseableHttpClient httpclient = HttpClients.createDefault();


        @Override
        public ReadOnlyHTTPResponse send(final ReadOnlyHTTPRequest httpRequest)
                throws IOException {

                ClassicRequestBuilder builder;
                switch (httpRequest.getMethod()) {
                        case GET:
                                builder = ClassicRequestBuilder.get();
                                break;
                        case POST:
                                builder = ClassicRequestBuilder.post();
                                break;
                        case PUT:
                                builder = ClassicRequestBuilder.put();
                                break;
                        case DELETE:
                                builder = ClassicRequestBuilder.delete();
                                break;
                        default:
                                throw new IOException("Unsupported HTTP method: " + httpRequest.getMethod());
                }
                builder.setUri(httpRequest.getURI());

                for (Map.Entry<String, List<String>> en: httpRequest.getHeaderMap().entrySet()) {
                        String headerName = en.getKey();
                        List<String> headerValues = en.getValue();
                        if (CollectionUtils.isEmpty(headerValues)) {
                                continue; // no header values, skip header
                        }
                        for (String headerValue: headerValues) {
                                builder.setHeader(headerName, headerValue);
                        }
                }

                if (httpRequest.getBody() != null) {
                        builder.setEntity(new ByteArrayEntity(httpRequest.getBody().getBytes(StandardCharsets.UTF_8), null));
                }

                ClassicHttpRequest request = builder.build();

                return httpclient.execute(request, response -> {
                        HTTPResponse httpResponse = new HTTPResponse(response.getCode());
                        httpResponse.setStatusMessage(response.getReasonPhrase());

                        for (Header header: response.getHeaders()) {
                                httpResponse.setHeader(header.getName(), header.getValue());
                        }

                        HttpEntity httpEntity = response.getEntity();
                        if (httpEntity != null) {
                                try {
                                        String body = EntityUtils.toString(httpEntity);
                                        if (StringUtils.isNotBlank(body)) {
                                                httpResponse.setBody(body);
                                        }
                                } catch (ParseException e) {
                                        throw new IOException(e);
                                }
                        }
                        return httpResponse;
                });
        }
}
