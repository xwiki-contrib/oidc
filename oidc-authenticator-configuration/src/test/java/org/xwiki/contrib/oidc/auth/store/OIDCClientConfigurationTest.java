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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.oidc.auth.internal.store.OIDCClientConfigurationClassDocumentInitializer;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.junit5.mockito.InjectMockComponents;

import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.test.MockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.InjectMockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Validate {@link OIDCClientConfiguration}.
 * 
 * @version $Id$
 */
@OldcoreTest
@ReferenceComponentList
class OIDCClientConfigurationTest
{
    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    @InjectMockComponents
    private OIDCClientConfigurationClassDocumentInitializer classInitializer;

    private XWikiDocument document;

    private BaseObject xobject;

    private OIDCClientConfiguration configuration;

    @BeforeEach
    void beforeEach() throws XWikiException
    {
        // Initialize the configuration class
        DocumentReference configurationClassReference = new DocumentReference(OIDCClientConfiguration.CLASS_REFERENCE,
            this.oldcore.getXWikiContext().getWikiReference());
        XWikiDocument classDocument =
            this.oldcore.getSpyXWiki().getDocument(configurationClassReference, this.oldcore.getXWikiContext());
        this.classInitializer.updateDocument(classDocument);
        this.oldcore.getSpyXWiki().saveDocument(classDocument, this.oldcore.getXWikiContext());

        // Initialize the configuration object
        this.document = this.oldcore.getSpyXWiki().getDocument(new DocumentReference("wiki", "space", "document"),
            this.oldcore.getXWikiContext());
        this.xobject =
            this.document.newXObject(OIDCClientConfiguration.CLASS_REFERENCE, this.oldcore.getXWikiContext());

        // Initialize the configuration
        this.configuration = new OIDCClientConfiguration(this.xobject);
    }

    @Test
    void getGroupsMappingRegex()
    {
        assertNull(this.configuration.getGroupMappingInclude());
        assertNull(this.configuration.getGroupMappingExclude());

        // check that empty string doesn't count as a set configuration
        this.xobject.setLargeStringValue(OIDCClientConfiguration.FIELD_GROUP_MAPPING_INCLUDE, "");
        this.xobject.setLargeStringValue(OIDCClientConfiguration.FIELD_GROUP_MAPPING_EXCLUDE, "");
        assertNull(this.configuration.getGroupMappingInclude());
        assertNull(this.configuration.getGroupMappingExclude());

        // check that an explicit configuration counts as a config and is returned as is
        this.xobject.setLargeStringValue(OIDCClientConfiguration.FIELD_GROUP_MAPPING_INCLUDE, "\\d+");
        this.xobject.setLargeStringValue(OIDCClientConfiguration.FIELD_GROUP_MAPPING_EXCLUDE, "\\d+");
        assertEquals(this.configuration.getGroupMappingInclude(), "\\d+");
        assertEquals(this.configuration.getGroupMappingInclude(), "\\d+");
    }

    @Test
    void getUserInfoRefreshRate()
    {
        assertNull(this.configuration.getUserInfoRefreshRate());

        this.xobject.setIntValue(OIDCClientConfiguration.FIELD_USER_INFO_REFRESH_RATE, -1);

        assertNull(this.configuration.getUserInfoRefreshRate());

        this.xobject.setIntValue(OIDCClientConfiguration.FIELD_USER_INFO_REFRESH_RATE, 0);

        assertEquals(0, this.configuration.getUserInfoRefreshRate());

        this.xobject.setIntValue(OIDCClientConfiguration.FIELD_USER_INFO_REFRESH_RATE, 42);

        assertEquals(42, this.configuration.getUserInfoRefreshRate());
    }

    @Test
    void getUserInfoSkip()
    {
        assertNull(this.configuration.getUserInfoSkip());

        this.xobject.setIntValue(OIDCClientConfiguration.FIELD_USER_INFO_SKIP, -1);

        assertNull(this.configuration.getUserInfoSkip());

        this.xobject.setIntValue(OIDCClientConfiguration.FIELD_USER_INFO_SKIP, 0);

        assertTrue(this.configuration.getUserInfoSkip());

        this.xobject.setIntValue(OIDCClientConfiguration.FIELD_USER_INFO_SKIP, 1);

        assertFalse(this.configuration.getUserInfoSkip());
    }

    @Test
    void getResponseType()
    {
        assertNull(this.configuration.getResponseType());

        this.xobject.setStringValue(OIDCClientConfiguration.FIELD_RESPONSE_TYPE, "code");

        assertEquals(List.of("code"), this.configuration.getResponseType());

        this.xobject.setStringValue(OIDCClientConfiguration.FIELD_RESPONSE_TYPE, "");

        assertNull(this.configuration.getResponseType());

        this.xobject.setStringValue(OIDCClientConfiguration.FIELD_RESPONSE_TYPE, "code,token");

        assertEquals(List.of("code", "token"), this.configuration.getResponseType());
    }

    @Test
    void getDiscoveryEndpoint()
    {
        // As for the other endpoints, an unset endpoint is an empty string, it's up to the caller to consider it as
        // unset
        assertEquals("", this.configuration.getDiscoveryEndpoint());

        this.configuration.setDiscoveryEndpoint("http://provider/custom/discovery");

        assertEquals("http://provider/custom/discovery", this.configuration.getDiscoveryEndpoint());
        assertEquals("http://provider/custom/discovery",
            this.xobject.getStringValue(OIDCClientConfiguration.FIELD_ENDPOINT_DISCOVERY));
    }

    @Test
    void isCreateUser()
    {
        // Default is to create users
        assertTrue(this.configuration.isCreateUser());

        this.configuration.setCreateUser(false);

        assertFalse(this.configuration.isCreateUser());
        assertEquals(0, this.xobject.getIntValue(OIDCClientConfiguration.FIELD_CREATE_USER));

        this.configuration.setCreateUser(true);

        assertTrue(this.configuration.isCreateUser());
        assertEquals(1, this.xobject.getIntValue(OIDCClientConfiguration.FIELD_CREATE_USER));
    }

    @Test
    void getHeaderTokenEnabled()
    {
        // Unset by default, so that the xwiki.properties value applies
        assertNull(this.configuration.getHeaderTokenEnabled());

        this.configuration.setHeaderTokenEnabled(true);

        assertTrue(this.configuration.getHeaderTokenEnabled());
        assertEquals(1, this.xobject.getIntValue(OIDCClientConfiguration.FIELD_HEADER_TOKEN_ENABLED));

        this.configuration.setHeaderTokenEnabled(false);

        assertFalse(this.configuration.getHeaderTokenEnabled());

        this.configuration.setHeaderTokenEnabled(null);

        assertNull(this.configuration.getHeaderTokenEnabled());
    }

    @Test
    void getHeaderTokenProperties()
    {
        assertEquals("", this.configuration.getHeaderTokenName());
        assertNull(this.configuration.getHeaderTokenAudience());
        assertNull(this.configuration.getHeaderTokenAlgorithms());

        this.configuration.setHeaderTokenName("X-Token");
        this.configuration.setHeaderTokenJWKSURI("https://gateway/jwks");
        this.configuration.setHeaderTokenIssuer("https://gateway");
        this.configuration.setHeaderTokenAudience(List.of("a1", "a2"));
        this.configuration.setHeaderTokenAlgorithms(List.of("RS256", "ES256"));
        this.configuration.setHeaderTokenUserIssuer("https://idp");

        assertEquals("X-Token", this.configuration.getHeaderTokenName());
        assertEquals("https://gateway/jwks", this.configuration.getHeaderTokenJWKSURI());
        assertEquals("https://gateway", this.configuration.getHeaderTokenIssuer());
        assertEquals(List.of("a1", "a2"), this.configuration.getHeaderTokenAudience());
        assertEquals(List.of("RS256", "ES256"), this.configuration.getHeaderTokenAlgorithms());
        assertEquals("https://idp", this.configuration.getHeaderTokenUserIssuer());

        // Several values can be entered on the same line too
        this.xobject.setLargeStringValue(OIDCClientConfiguration.FIELD_HEADER_TOKEN_ALGORITHMS, "RS256,PS256");

        assertEquals(List.of("RS256", "PS256"), this.configuration.getHeaderTokenAlgorithms());
    }
}
