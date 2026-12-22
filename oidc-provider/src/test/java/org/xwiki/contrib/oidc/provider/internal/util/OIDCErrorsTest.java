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

import java.net.URI;

import org.apache.commons.lang3.StringUtils;
import org.junit.jupiter.api.Test;

import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Validate {@link OIDCErrors}.
 *
 * @version $Id$
 */
class OIDCErrorsTest
{
    private static HTTPResponse response(String body)
    {
        HTTPResponse response = new HTTPResponse(400);
        response.setBody(body);

        return response;
    }

    @Test
    void describeStandardError()
    {
        assertEquals("[code] (HTTP status [400])", OIDCErrors.describe(response("body"), new ErrorObject("code")));
        assertEquals("[code] The description (HTTP status [400])",
            OIDCErrors.describe(response("body"), new ErrorObject("code", "The description")));

        HTTPResponse response = response("body");
        response.setStatusMessage("Bad Request");
        assertEquals("[code] The description (https://provider/error) (HTTP status [400 Bad Request])",
            OIDCErrors.describe(response,
                new ErrorObject("code", "The description", 400, URI.create("https://provider/error"))));
    }

    @Test
    void describeWithoutStandardError()
    {
        assertEquals("Proxy error (HTTP status [400])", OIDCErrors.describe(response(" Proxy\n error "), null));
        assertEquals("Proxy error (HTTP status [400])",
            OIDCErrors.describe(response("Proxy error"), new ErrorObject(null)));
        assertEquals("no error indicated in the response (HTTP status [400])",
            OIDCErrors.describe(response(null), null));
        assertEquals(StringUtils.repeat('a', 497) + "... (HTTP status [400])",
            OIDCErrors.describe(response(StringUtils.repeat('a', 501)), null));
    }
}
