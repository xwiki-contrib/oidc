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

import javax.inject.Named;
import javax.inject.Singleton;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration;

import com.xpn.xwiki.doc.AbstractMandatoryClassInitializer;
import com.xpn.xwiki.objects.classes.BaseClass;
import com.xpn.xwiki.objects.classes.TextAreaClass;
import com.xpn.xwiki.objects.meta.PasswordMetaClass;

/**
 * Document initializer for the OIDC client configuration class.
 *
 * @version $Id$
 * @since 1.30
 */
@Component
@Named(OIDCClientConfiguration.CLASS_FULLNAME)
@Singleton
public class OIDCClientConfigurationClassDocumentInitializer extends AbstractMandatoryClassInitializer
{
    private static final String SELECT = "select";

    private static final String PIPE = "|";

    /**
     * Builds a new {@link OIDCClientConfigurationClassDocumentInitializer}.
     */
    public OIDCClientConfigurationClassDocumentInitializer()
    {
        super(OIDCClientConfiguration.CLASS_REFERENCE, "OpenID Connect Client Configuration Class");
    }

    @Override
    protected void createClass(BaseClass xclass)
    {
        xclass.addTextField(OIDCClientConfiguration.FIELD_CONFIGURATION_NAME, "Configuration name", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_CLAIM_GROUP, "Group claim", 255);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_GROUP_MAPPING, "Group mapping", 50, 10,
            TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_GROUP_MAPPING_INCLUDE, "Group mapping inclusions regex",
            255, 1, TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_GROUP_MAPPING_EXCLUDE, "Group mapping exclusions regex ",
            255, 1, TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_ALLOWED_GROUPS, "Allowed groups", 50, 10,
            TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_FORBIDDEN_GROUPS, "Forbidden groups", 50, 10,
            TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextField(OIDCClientConfiguration.FIELD_FORMATTER_USER_SUBJECT, "Subject formatter", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_PATTERN, "Subject forbidden pattern", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_REPLACEMENT, "Subject forbidden replacement", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_FORMATTER_USER_NAME, "XWiki username formatter", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_FORMATTER_USER_NAME_FORBIDDEN_PATTERN, "XWiki username forbidden pattern", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_FORMATTER_USER_NAME_FORBIDDEN_REPLACEMENT, "XWiki username forbidden replacement", 255);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_USER_MAPPING, "User mapping", 50, 10,
            TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextField(OIDCClientConfiguration.FIELD_PROVIDER, "OIDC provider", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_ENDPOINT_DISCOVERY, "Discovery OIDC endpoint", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_ENDPOINT_AUTHORIZATION, "Authorization OIDC endpoint", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_ENDPOINT_TOKEN, "Token OIDC endpoint", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_ENDPOINT_USERINFO, "User info OIDC endpoint", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_ENDPOINT_LOGOUT, "Logout OIDC endpoint", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_CLIENT_ID, "Client ID", 255);
        xclass.addPasswordField(OIDCClientConfiguration.FIELD_CLIENT_SECRET, "Secret", 255, PasswordMetaClass.CLEAR);
        xclass.addStaticListField(OIDCClientConfiguration.FIELD_ENDPOINT_TOKEN_METHOD, "Token endpoint authentication method",
            String.join(PIPE, "client_secret_basic", "client_secret_post"),
            OIDCClientConfiguration.DEFAULT_TOKEN_ENDPOINT_METHOD);
        xclass.addTextField(OIDCClientConfiguration.FIELD_ENDPOINT_USERINFO_METHOD, "User information endpoint method",
            255);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_ENDPOINT_USERINFO_HEADERS, "User info endpoint headers",
            50, 10, TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addStaticListField(OIDCClientConfiguration.FIELD_ENDPOINT_LOGOUT_METHOD, "Logout endpoint method",
            String.join(PIPE, "GET", "POST", "SERVER"), "GET");
        xclass.addBooleanField(OIDCClientConfiguration.FIELD_SKIPPED, "Is authentication skipped ?", SELECT, false);
        xclass.addBooleanField(OIDCClientConfiguration.FIELD_TRY_LOCAL, "Is standard authenticator allowed?", SELECT, true);
        xclass.addTextField(OIDCClientConfiguration.FIELD_SCOPE, "Scope", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_RESPONSE_TYPE, "Response type", 255);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_CLAIMS_ID_TOKEN, "ID Token Claims", 50, 10,
            TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_CLAIMS_USER_INFO, "User info Claims", 50, 10,
            TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_CLAIMS, "Claims", 120, 25,
            TextAreaClass.EditorType.PURE_TEXT, TextAreaClass.ContentType.PURE_TEXT);
        xclass.addNumberField(OIDCClientConfiguration.FIELD_USER_INFO_REFRESH_RATE, "User info refresh rate", 5,
            "integer");
        xclass.addBooleanField(OIDCClientConfiguration.FIELD_USER_INFO_SKIP, "Is user info skipped ?", SELECT);
        xclass.addBooleanField(OIDCClientConfiguration.FIELD_ENABLE_USER,
            "Should user profiles be enabled on first login ?", SELECT, true);
        xclass.addBooleanField(OIDCClientConfiguration.FIELD_CREATE_USER,
            "Should users be created automatically on first login ?", SELECT, true);
        xclass.addTextField(OIDCClientConfiguration.FIELD_AFTER_LOGOUT_URL, "URL after Logout", 255);
        xclass.addStaticListField(OIDCClientConfiguration.FIELD_TOKEN_STORAGE_SCOPE, "Store tokens",
            String.join(PIPE,
                OIDCClientConfiguration.TokenStorageScope.NONE.name(),
                OIDCClientConfiguration.TokenStorageScope.USER.name(),
                OIDCClientConfiguration.TokenStorageScope.WIKI.name()),
            OIDCClientConfiguration.DEFAULT_TOKEN_STORAGE.name());
        xclass.addBooleanField(OIDCClientConfiguration.FIELD_SKIP_LOGOUT_ID_TOKEN,
            "Skip ID Token at logout", SELECT, false);
        xclass.addBooleanField(OIDCClientConfiguration.FIELD_HEADER_TOKEN_ENABLED,
            "Is authentication from an HTTP header token enabled ?", SELECT);
        xclass.addTextField(OIDCClientConfiguration.FIELD_HEADER_TOKEN_NAME, "HTTP header containing the token", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_HEADER_TOKEN_JWKS_URI,
            "JSON Web Key Set URI used to verify the HTTP header token", 255);
        xclass.addTextField(OIDCClientConfiguration.FIELD_HEADER_TOKEN_ISSUER, "Expected issuer of the HTTP header token",
            255);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_HEADER_TOKEN_AUDIENCE,
            "Accepted audiences of the HTTP header token", 50, 5, TextAreaClass.EditorType.PURE_TEXT,
            TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextAreaField(OIDCClientConfiguration.FIELD_HEADER_TOKEN_ALGORITHMS,
            "Accepted signature algorithms of the HTTP header token", 50, 5, TextAreaClass.EditorType.PURE_TEXT,
            TextAreaClass.ContentType.PURE_TEXT);
        xclass.addTextField(OIDCClientConfiguration.FIELD_HEADER_TOKEN_USER_ISSUER,
            "Issuer associated with the users authenticated from the HTTP header token", 255);
    }
}
