/*
 * See the NOTICE file distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this software; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
 * 02110-1301 USA, or see the FSF site: http://www.fsf.org.
 */
package org.xwiki.contrib.oidc.provider.internal.util;

import org.apache.commons.lang3.StringUtils;
import org.junit.jupiter.api.Test;

import com.nimbusds.oauth2.sdk.http.HTTPResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Validate {@link OIDCErrors}.
 *
 * @version $Id$
 */
class OIDCErrorsTest
{
    private static HTTPResponse response(String contentType, String body)
    {
        HTTPResponse response = new HTTPResponse(400);
        response.setHeader("Content-Type", contentType);
        response.setBody(body);

        return response;
    }

    private static HTTPResponse json(String body)
    {
        return response("application/json", body);
    }

    private static HTTPResponse text(String body)
    {
        return response("text/plain", body);
    }

    @Test
    void describeErrorInBody()
    {
        assertEquals("[code] (HTTP status [400])", OIDCErrors.describe(json("{\"error\":\"code\"}")));
        assertEquals("[code] The description (HTTP status [400])",
            OIDCErrors.describe(json("{\"error\":\"code\",\"error_description\":\"The description\"}")));

        HTTPResponse response = json("{\"error\":\"code\",\"error_description\":\"The description\","
            + "\"error_uri\":\"https://provider/error\"}");
        response.setStatusMessage("Bad Request");
        assertEquals("[code] The description (https://provider/error) (HTTP status [400 Bad Request])",
            OIDCErrors.describe(response));
    }

    @Test
    void describeErrorInHeader()
    {
        HTTPResponse response = text("The body");
        response.setWWWAuthenticate("Bearer error=\"invalid_token\", error_description=\"The token expired\"");

        assertEquals("[invalid_token] The token expired (HTTP status [400])", OIDCErrors.describe(response));
    }

    @Test
    void describeErrorInBodyWithHeaderWithoutError()
    {
        HTTPResponse response = json("{\"error\":\"invalid_client\"}");

        // The token endpoint can indicate the supported client authentication
        response.setWWWAuthenticate("Basic realm=\"provider\"");
        assertEquals("[invalid_client] (HTTP status [400])", OIDCErrors.describe(response));

        response.setWWWAuthenticate("Bearer");
        assertEquals("[invalid_client] (HTTP status [400])", OIDCErrors.describe(response));
    }

    @Test
    void describeWithoutStandardError()
    {
        assertEquals("Proxy error (HTTP status [400])", OIDCErrors.describe(text(" Proxy\n error ")));
        assertEquals("{\"message\":\"failure\"} (HTTP status [400])",
            OIDCErrors.describe(json("{\"message\":\"failure\"}")));
        assertEquals("no error indicated in the response (HTTP status [400])", OIDCErrors.describe(text(null)));
        assertEquals(StringUtils.repeat('a', 497) + "... (HTTP status [400])",
            OIDCErrors.describe(text(StringUtils.repeat('a', 501))));
    }
}
