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
package org.xwiki.contrib.oidc.auth.internal;

/**
 * Thrown when the access token found in the HTTP header of the request is rejected (invalid signature, expired,
 * unexpected type, issuer or audience, etc.): the sender of the request should get a new token.
 *
 * @version $Id$
 * @since 2.32.0
 */
public class OIDCExternalTokenRejectedException extends Exception
{
    private static final long serialVersionUID = 1L;

    /**
     * @param message the reason why the token was rejected
     * @param cause the error raised while validating the token
     */
    public OIDCExternalTokenRejectedException(String message, Throwable cause)
    {
        super(message, cause);
    }
}
