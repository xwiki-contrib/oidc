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
package org.xwiki.contrib.oidc.auth.store;

import java.util.List;

import org.xwiki.component.annotation.Role;

/**
 * Give access to the wiki configuration shared by all the OpenID Connect clients (e.g. the default client
 * configuration to use). The settings of the authentication from a token set in an HTTP header are read from the main
 * wiki, whatever the current wiki.
 *
 * @version $Id$
 * @since 2.28.0
 */
@Role
public interface OIDCClientsConfigurationStore
{
    /**
     * @return the name of the cookie in which the name of the OIDC client configuration to use is stored, or
     *     {@code null} if not set in the current wiki
     */
    String getClientConfigurationCookie();

    /**
     * @return the name of the default OIDC client configuration, or {@code null} if not set in the current wiki
     */
    String getDefaultClientConfiguration();

    /**
     * @return true if users should be authenticated from a token set in an HTTP header of the request (by an
     *     authenticating gateway in front of XWiki, for example), {@code null} if not set in the main wiki
     * @since 2.32.0
     */
    default Boolean getExternalTokenEnabled()
    {
        return null;
    }

    /**
     * @return the name of the HTTP header containing the token, or {@code null} if not set in the main wiki
     * @since 2.32.0
     */
    default String getExternalTokenHeader()
    {
        return null;
    }

    /**
     * @return the URI of the JSON Web Key Set used to verify the signature of the token, or {@code null} if not set in
     *     the main wiki
     * @since 2.32.0
     */
    default String getExternalTokenJWKSURI()
    {
        return null;
    }

    /**
     * @return the expected issuer of the token, or {@code null} if not set in the main wiki
     * @since 2.32.0
     */
    default String getExternalTokenIssuer()
    {
        return null;
    }

    /**
     * @return the accepted audiences of the token, or {@code null} if not set in the main wiki
     * @since 2.32.0
     */
    default List<String> getExternalTokenAudience()
    {
        return null;
    }

    /**
     * @return the accepted algorithms of the token signature, or {@code null} if not set in the main wiki
     * @since 2.32.0
     */
    default List<String> getExternalTokenAlgorithms()
    {
        return null;
    }

    /**
     * @return the issuer to associate with the users authenticated from the token, in place of the issuer of the
     *     token, or {@code null} if not set in the main wiki
     * @since 2.32.0
     */
    default String getExternalTokenUserIssuer()
    {
        return null;
    }
}
