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

import java.util.List;

import javax.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.security.authorization.AuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Validate {@link DefaultOIDCClientsConfigurationStore}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultOIDCClientsConfigurationStoreTest
{
    private static final WikiReference MAIN_WIKI = new WikiReference("xwiki");

    private static final WikiReference SUBWIKI = new WikiReference("subwiki");

    private static final DocumentReference MAIN_AUTHOR = new DocumentReference("xwiki", "XWiki", "MainAdmin");

    private static final DocumentReference SUBWIKI_AUTHOR = new DocumentReference("xwiki", "XWiki", "SubwikiAdmin");

    @InjectMockComponents
    private DefaultOIDCClientsConfigurationStore store;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    private AuthorizationManager authorizationManager;

    private XWikiContext xcontext;

    private XWiki xwiki;

    /**
     * The configuration of the main wiki.
     */
    private BaseObject mainObject;

    /**
     * The configuration of the current wiki, a subwiki.
     */
    private BaseObject subwikiObject;

    @BeforeEach
    void beforeEach() throws Exception
    {
        this.xcontext = mock(XWikiContext.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);
        when(this.xcontext.getMainXWiki()).thenReturn(MAIN_WIKI.getName());
        when(this.xcontext.getWikiId()).thenReturn(SUBWIKI.getName());
        this.xwiki = mock(XWiki.class);
        when(this.xcontext.getWiki()).thenReturn(this.xwiki);

        XWikiDocument mainDocument = mockDocument(MAIN_WIKI, MAIN_AUTHOR);
        when(this.xwiki.getDocument(new DocumentReference(OIDCClientsConfigurationDocumentInitializer.REFERENCE,
            MAIN_WIKI), this.xcontext)).thenReturn(mainDocument);
        this.mainObject = mockObject(mainDocument);

        // The current wiki document, resolved from the local reference
        XWikiDocument subwikiDocument = mockDocument(SUBWIKI, SUBWIKI_AUTHOR);
        when(this.xwiki.getDocument(OIDCClientsConfigurationDocumentInitializer.REFERENCE, this.xcontext))
            .thenReturn(subwikiDocument);
        this.subwikiObject = mockObject(subwikiDocument);
    }

    private XWikiDocument mockDocument(WikiReference wiki, DocumentReference author)
    {
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getDocumentReference())
            .thenReturn(new DocumentReference(OIDCClientsConfigurationDocumentInitializer.REFERENCE, wiki));
        when(document.getAuthorReference()).thenReturn(author);
        when(this.authorizationManager.hasAccess(Right.ADMIN, author, wiki)).thenReturn(true);

        return document;
    }

    private BaseObject mockObject(XWikiDocument document)
    {
        BaseObject xobject = mock(BaseObject.class);
        when(xobject.getStringValue(anyString())).thenReturn("");
        when(xobject.getIntValue(anyString(), any(Integer.class))).thenAnswer(i -> i.getArgument(1));
        when(document.getXObject(OIDCClientsConfigurationClassDocumentInitializer.CLASS_REFERENCE))
            .thenReturn(xobject);

        return xobject;
    }

    private void setValue(BaseObject xobject, String field, String value)
    {
        when(xobject.getStringValue(field)).thenReturn(value);
    }

    private void setEnabled(BaseObject xobject, int value)
    {
        when(xobject.getIntValue(OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_ENABLED, -1))
            .thenReturn(value);
    }

    @Test
    void getClientConfigurationFromCurrentWiki()
    {
        setValue(this.subwikiObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_DEFAULT_CLIENT_CONFIGURATION,
            "subwiki-client");
        setValue(this.subwikiObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_CLIENT_CONFIGURATION_COOKIE,
            "subwiki-cookie");

        assertEquals("subwiki-client", this.store.getDefaultClientConfiguration());
        assertEquals("subwiki-cookie", this.store.getClientConfigurationCookie());
    }

    @Test
    void getExternalTokenWhenNotSet()
    {
        assertNull(this.store.getExternalTokenEnabled());
        assertNull(this.store.getExternalTokenHeader());
        assertNull(this.store.getExternalTokenJWKSURI());
        assertNull(this.store.getExternalTokenIssuer());
        assertNull(this.store.getExternalTokenAudience());
        assertNull(this.store.getExternalTokenAlgorithms());
        assertNull(this.store.getExternalTokenUserIssuer());
    }

    @Test
    void getExternalTokenFromMainWiki()
    {
        setEnabled(this.mainObject, 1);
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_HEADER,
            "X-Token");
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_JWKS_URI,
            "https://gateway/jwks");
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_ISSUER,
            "https://gateway");
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_AUDIENCE,
            "a1\na2\n");
        // Several values can be entered on the same line too
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_ALGORITHMS,
            "RS256, PS256");
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_USER_ISSUER,
            "https://idp");

        assertTrue(this.store.getExternalTokenEnabled());
        assertEquals("X-Token", this.store.getExternalTokenHeader());
        assertEquals("https://gateway/jwks", this.store.getExternalTokenJWKSURI());
        assertEquals("https://gateway", this.store.getExternalTokenIssuer());
        assertEquals(List.of("a1", "a2"), this.store.getExternalTokenAudience());
        assertEquals(List.of("RS256", "PS256"), this.store.getExternalTokenAlgorithms());
        assertEquals("https://idp", this.store.getExternalTokenUserIssuer());

        setEnabled(this.mainObject, 0);

        assertFalse(this.store.getExternalTokenEnabled());
    }

    @Test
    void getExternalTokenIgnoresSubwiki()
    {
        // A subwiki administrator must not be able to change how the tokens are validated
        setEnabled(this.subwikiObject, 1);
        setValue(this.subwikiObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_JWKS_URI,
            "https://attacker/jwks");
        setValue(this.subwikiObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_USER_ISSUER,
            "https://idp");
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_JWKS_URI,
            "https://gateway/jwks");

        assertNull(this.store.getExternalTokenEnabled());
        assertEquals("https://gateway/jwks", this.store.getExternalTokenJWKSURI());
        assertNull(this.store.getExternalTokenUserIssuer());
    }

    @Test
    void getExternalTokenIgnoredWhenAuthorIsNotAdmin()
    {
        setEnabled(this.mainObject, 1);
        setValue(this.mainObject, OIDCClientsConfigurationClassDocumentInitializer.FIELD_EXTERNAL_TOKEN_ISSUER,
            "https://gateway");
        when(this.authorizationManager.hasAccess(Right.ADMIN, MAIN_AUTHOR, MAIN_WIKI)).thenReturn(false);

        assertNull(this.store.getExternalTokenIssuer());
        assertNull(this.store.getExternalTokenEnabled());
    }
}
