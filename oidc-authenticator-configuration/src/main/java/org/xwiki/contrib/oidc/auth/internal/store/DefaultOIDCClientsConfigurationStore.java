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
package org.xwiki.contrib.oidc.auth.internal.store;

import java.util.Arrays;
import java.util.List;

import javax.inject.Inject;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.oidc.auth.store.OIDCClientsConfigurationStore;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.security.authorization.AuthorizationManager;
import org.xwiki.security.authorization.Right;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

/**
 * Default implementation of {@link OIDCClientsConfigurationStore}, reading the configuration stored in the
 * {@link OIDCClientsConfigurationDocumentInitializer#REFERENCE} document of the current wiki.
 *
 * @version $Id$
 * @since 2.28.0
 */
@Component
@Singleton
public class DefaultOIDCClientsConfigurationStore implements OIDCClientsConfigurationStore
{
    /**
     * The values of a list can be entered one per line, or separated by commas or pipes.
     */
    private static final String LIST_SPLIT_REGEX = "\\s*(\\r?\\n|,|\\|)\\s*";

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private AuthorizationManager authorizationManager;

    @Inject
    private Logger logger;

    @Override
    public String getClientConfigurationCookie()
    {
        return getValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_CLIENT_CONFIGURATION_COOKIE);
    }

    @Override
    public String getDefaultClientConfiguration()
    {
        return getValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_DEFAULT_CLIENT_CONFIGURATION);
    }

    @Override
    public Boolean getExternalTokenEnabled()
    {
        BaseObject xobject = getMainWikiConfigurationObject();
        if (xobject != null) {
            int value =
                xobject.getIntValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_ENABLED, -1);
            if (value >= 0) {
                return value == 1;
            }
        }

        return null;
    }

    @Override
    public String getExternalTokenHeader()
    {
        return getMainWikiValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_HEADER);
    }

    @Override
    public String getExternalTokenJWKSURI()
    {
        return getMainWikiValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_JWKS_URI);
    }

    @Override
    public String getExternalTokenIssuer()
    {
        return getMainWikiValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_ISSUER);
    }

    @Override
    public List<String> getExternalTokenAudience()
    {
        return getList(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_AUDIENCE);
    }

    @Override
    public List<String> getExternalTokenAlgorithms()
    {
        return getList(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_ALGORITHMS);
    }

    @Override
    public String getExternalTokenUserIssuer()
    {
        return getMainWikiValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_USER_ISSUER);
    }

    private List<String> getList(String field)
    {
        String value = getMainWikiValue(field);

        return value != null ? Arrays.asList(value.trim().split(LIST_SPLIT_REGEX)) : null;
    }

    private String getValue(String field)
    {
        return getValue(getConfigurationObject(null), field);
    }

    /**
     * The authentication from a token set in an HTTP header is configured for the whole farm (the users it creates are
     * global users): a subwiki administrator must not be able to change how the tokens are validated.
     */
    private String getMainWikiValue(String field)
    {
        return getValue(getMainWikiConfigurationObject(), field);
    }

    private String getValue(BaseObject xobject, String field)
    {
        if (xobject != null) {
            String value = xobject.getStringValue(field);
            if (StringUtils.isNotBlank(value)) {
                return value;
            }
        }

        return null;
    }

    private BaseObject getMainWikiConfigurationObject()
    {
        return getConfigurationObject(new WikiReference(this.contextProvider.get().getMainXWiki()));
    }

    /**
     * @param wiki the wiki containing the configuration, {@code null} for the current wiki
     */
    private BaseObject getConfigurationObject(WikiReference wiki)
    {
        XWikiContext xcontext = this.contextProvider.get();

        try {
            XWikiDocument document = wiki != null
                ? xcontext.getWiki().getDocument(
                    new DocumentReference(OIDCClientsConfigurationDocumentInitializer.REFERENCE, wiki), xcontext)
                : xcontext.getWiki().getDocument(OIDCClientsConfigurationDocumentInitializer.REFERENCE, xcontext);

            // Make sure the configuration was set by someone allowed to do it
            if (!this.authorizationManager.hasAccess(Right.ADMIN, document.getAuthorReference(),
                document.getDocumentReference().getWikiReference())) {
                this.logger.debug(
                    "Ignoring the OIDC clients configuration from document [{}]"
                        + " because the author [{}] does not have wiki ADMIN right",
                    document.getDocumentReference(), document.getAuthorReference());

                return null;
            }

            return document.getXObject(OIDCClientsConfigurationClassDocumentInitializer.CLASS_REFERENCE);
        } catch (XWikiException e) {
            this.logger.error("Failed to load the OIDC clients configuration in wiki [{}]",
                wiki != null ? wiki.getName() : xcontext.getWikiId(), e);
        }

        return null;
    }
}
