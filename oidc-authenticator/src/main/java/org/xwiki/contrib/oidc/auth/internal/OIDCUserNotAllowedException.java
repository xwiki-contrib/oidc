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

import org.xwiki.contrib.oidc.provider.internal.OIDCProviderException;

/**
 * Indicate that the user authenticated by the provider is not allowed to log in, because of the client configuration
 * (allowed or forbidden groups, disabled user creation, etc.). It's an expected situation which is reported to the
 * user with a generic message instead of a technical error, the detail message being only meant for the
 * administrator.
 *
 * @version $Id$
 * @since 2.32.0
 */
public class OIDCUserNotAllowedException extends OIDCProviderException
{
    private static final long serialVersionUID = 1L;

    /**
     * @param message the technical detail message, meant for the administrator (logs)
     */
    public OIDCUserNotAllowedException(String message)
    {
        super(message);
    }
}
