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

import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.token.BearerTokenError;

/**
 * Helper to describe the errors received in response to OAuth2 and OpenID Connect requests.
 *
 * @version $Id$
 * @since 2.33.0
 */
public final class OIDCErrors
{
    private static final int MAX_BODY_LENGTH = 500;

    private OIDCErrors()
    {
        // Utility class
    }

    /**
     * Describe why a request was rejected, with everything indicated by the response: the code, the description and
     * the URI of the standard OAuth2 error (see
     * <a href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">RFC 6749 section 5.2</a>) and the HTTP
     * status. For example {@code [invalid_grant] Token is not active (HTTP status [400 Bad Request])} for an expired
     * refresh token. When there is no standard error, the (abbreviated) body of the response is used instead.
     *
     * @param httpResponse the error response
     * @return the description of the error
     */
    public static String describe(HTTPResponse httpResponse)
    {
        ErrorObject error = parse(httpResponse);
        StringBuilder reason = new StringBuilder();

        if (error.getCode() != null) {
            reason.append('[').append(error.getCode()).append(']');
            if (error.getDescription() != null) {
                reason.append(' ').append(error.getDescription());
            }
            if (error.getURI() != null) {
                reason.append(" (").append(error.getURI()).append(')');
            }
        } else {
            // Not a standard OAuth2 error response, the body is the only available indication
            String body =
                StringUtils.abbreviate(StringUtils.normalizeSpace(httpResponse.getBody()), MAX_BODY_LENGTH);
            reason.append(StringUtils.defaultIfBlank(body, "no error indicated in the response"));
        }

        reason.append(" (HTTP status [").append(httpResponse.getStatusCode());
        if (StringUtils.isNotBlank(httpResponse.getStatusMessage())) {
            reason.append(' ').append(httpResponse.getStatusMessage());
        }
        reason.append("])");

        return reason.toString();
    }

    /**
     * Parse the standard error of a response. It's located in the {@code WWW-Authenticate} header when a request
     * authenticated with an access token is rejected (see
     * <a href="https://datatracker.ietf.org/doc/html/rfc6750#section-3">RFC 6750 section 3</a>), and in the JSON body
     * in the other cases.
     *
     * @return the error, without any code if the response does not contain a standard error
     */
    private static ErrorObject parse(HTTPResponse httpResponse)
    {
        String authenticate = httpResponse.getWWWAuthenticate();
        if (authenticate != null) {
            try {
                ErrorObject error = BearerTokenError.parse(authenticate);
                if (error.getCode() != null) {
                    return error;
                }
            } catch (ParseException e) {
                // Not a Bearer challenge, the error can only be in the body
            }
        }

        return ErrorObject.parse(httpResponse);
    }
}
