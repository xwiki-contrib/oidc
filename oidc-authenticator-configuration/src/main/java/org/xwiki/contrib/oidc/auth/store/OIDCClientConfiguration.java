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

import java.util.Arrays;
import java.util.List;

import org.apache.commons.lang3.StringUtils;
import org.xwiki.model.reference.LocalDocumentReference;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.objects.BaseObject;

/**
 * Helper wrapping a BaseObject to make easier to manipulate OIDC client configuration.
 *
 * @version $Id$
 * @since 1.30
 */
public class OIDCClientConfiguration
{
    /**
     * The String reference of the class defining the object which contains an OIDC configuration.
     */
    public static final String CLASS_FULLNAME = "XWiki.OIDC.ClientConfigurationClass";

    /**
     * The local reference of the configuration class.
     */
    public static final LocalDocumentReference CLASS_REFERENCE =
        new LocalDocumentReference(Arrays.asList(XWiki.SYSTEM_SPACE, "OIDC"), "ClientConfigurationClass");

    /**
     * Name of the property containing the configuration.
     */
    public static final String FIELD_CONFIGURATION_NAME = "configurationName";

    /**
     * Name of the property containing the groups claim.
     */
    public static final String FIELD_CLAIM_GROUP = "groupsClaim";

    /**
     * Name of the property containing the group mappings.
     */
    public static final String FIELD_GROUP_MAPPING = "groupsMapping";

    /**
     * Name of the property containing the group mapping include regex (when group mapping is not specified).
     *
     * @since 2.19.0
     */
    public static final String FIELD_GROUP_MAPPING_INCLUDE = "groupsMappingInclude";

    /**
     * Name of the property containing the group mapping exclude regex (when group mapping is not specified).
     *
     * @since 2.19.0
     */
    public static final String FIELD_GROUP_MAPPING_EXCLUDE = "groupsMappingExclude";

    /**
     * Name of the property containing the allowed groups.
     */
    public static final String FIELD_ALLOWED_GROUPS = "allowedGroups";

    /**
     * Name of the property containing the forbidden groups.
     */
    public static final String FIELD_FORBIDDEN_GROUPS = "forbiddenGroups";

    /**
     * Name of the property containing the ID token claims.
     */
    public static final String FIELD_CLAIMS_ID_TOKEN = "idTokenClaims";

    /**
     * Name of the property containing the user info claims.
     */
    public static final String FIELD_CLAIMS_USER_INFO = "userInfoClaims";

    /**
     * Name of the property containing the id token and user info claims in a single json.
     * 
     * @since 2.8.0
     */
    public static final String FIELD_CLAIMS = "claims";

    /**
     * Name of the property containing the user name formatter.
     */
    public static final String FIELD_FORMATTER_USER_NAME = "userNameFormatter";

    /**
     * Name of the property containing the user subject formatter.
     * 
     * @since 2.23.0
     */
    public static final String FIELD_FORMATTER_USER_NAME_FORBIDDEN_PATTERN = "userNameForbiddenPattern";

    /**
     * Name of the property containing the user subject formatter.
     * 
     * @since 2.23.0
     */
    public static final String FIELD_FORMATTER_USER_NAME_FORBIDDEN_REPLACEMENT = "userNameForbiddenReplacement";

    /**
     * Name of the property containing the user subject formatter.
     */
    public static final String FIELD_FORMATTER_USER_SUBJECT = "userSubjectFormatter";

    /**
     * Name of the property containing the user subject formatter.
     * 
     * @since 2.23.0
     */
    public static final String FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_PATTERN = "userSubjectForbiddenPattern";

    /**
     * Name of the property containing the user subject formatter.
     * 
     * @since 2.23.0
     */
    public static final String FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_REPLACEMENT = "userSubjectForbiddenReplacement";

    /**
     * Name of the property containing the user mapping.
     */
    public static final String FIELD_USER_MAPPING = "userMapping";

    /**
     * Name of the property containing the OIDC provider.
     * 
     * @since 2.26.0
     */
    public static final String FIELD_PROVIDER = "provider";

    /**
     * Name of the property containing the XWiki provider.
     * 
     * @deprecated use {@link #FIELD_PROVIDER} instead
     */
    @Deprecated(since = "2.26.0")
    public static final String FIELD_XWIKI_PROVIDER = "xwikiProvider";

    /**
     * Name of the property containing the discovery endpoint.
     * 
     * @since 2.26.0
     */
    public static final String FIELD_ENDPOINT_DISCOVERY = "discoveryEndpoint";

    /**
     * Name of the property containing the authorization endpoint.
     */
    public static final String FIELD_ENDPOINT_AUTHORIZATION = "authorizationEndpoint";

    /**
     * Name of the property containing the token endpoint.
     */
    public static final String FIELD_ENDPOINT_TOKEN = "tokenEndpoint";

    /**
     * Name of the property containing the user info endpoint.
     */
    public static final String FIELD_ENDPOINT_USERINFO = "userInfoEndpoint";

    /**
     * Name of the property containing the logout endpoint.
     */
    public static final String FIELD_ENDPOINT_LOGOUT = "logoutEndpoint";

    /**
     * Name of the property containing the token endpoint authentication method.
     */
    public static final String FIELD_ENDPOINT_TOKEN_METHOD = "tokenEndpointMethod";

    /**
     * The default token endpoint method that should be used.
     *
     * @since 2.16.0
     */
    public static final String DEFAULT_TOKEN_ENDPOINT_METHOD = "client_secret_basic";

    /**
     * Name of the property containing the user info endpoint method.
     */
    public static final String FIELD_ENDPOINT_USERINFO_METHOD = "userInfoEndpointMethod";

    /**
     * Name of the property containing the user info endpoint headers.
     */
    public static final String FIELD_ENDPOINT_USERINFO_HEADERS = "userInfoEndpointHeaders";

    /**
     * Name of the property containing the logout endpoint method.
     */
    public static final String FIELD_ENDPOINT_LOGOUT_METHOD = "logoutEndpointMethod";

    /**
     * Name of the property containing the token to use to register the client.
     * 
     * @since 2.4.0
     */
    public static final String FIELD_ENDPOINT_REGISTER_TOKEN = "registerEndpointToken";

    /**
     * Name of the property containing the client id.
     */
    public static final String FIELD_CLIENT_ID = "clientId";

    /**
     * Name of the property containing the client secret.
     */
    public static final String FIELD_CLIENT_SECRET = "clientSecret";

    /**
     * Name of the property indicating if this client configuration should be skipped.
     */
    public static final String FIELD_SKIPPED = "skipped";

    /**
     * Name of the property indicating if it's allowed to use the standard authenticator.
     * 
     * @since 2.24.0
     */
    public static final String FIELD_TRY_LOCAL = "tryLocal";

    /**
     * Name of the property containing the scope.
     */
    public static final String FIELD_SCOPE = "scope";

    /**
     * Name of the property containing the scope.
     * 
     * @since 2.7.0
     */
    public static final String FIELD_RESPONSE_TYPE = "responseType";

    /**
     * Name of the property containing the user info refresh rate.
     */
    public static final String FIELD_USER_INFO_REFRESH_RATE = "userInfoRefreshRate";

    /**
     * Name of the property indicating if the userinfo should be skipped.
     * 
     * @since 2.9.0
     */
    public static final String FIELD_USER_INFO_SKIP = "userInfoSkip";

    /**
     * The name of the property defining if users should be enabled by default or not.
     *
     * @since 2.5.0
     */
    public static final String FIELD_ENABLE_USER = "enableUser";

    /**
     * The name of the property defining if users should be created automatically when they successfully authenticate
     * via OIDC but do not already have an account.
     *
     * @since 2.30.0
     */
    public static final String FIELD_CREATE_USER = "createUser";

    /**
     * The name of the property defining a dedicated URL to go to after logout. If set, after logout the browser will be
     * redirected to that URL instead of the previous XWiki page.
     *
     * @since 2.13.2
     */
    public static final String FIELD_AFTER_LOGOUT_URL = "afterLogoutURL";

    /**
     * Define the scope of authorization tokens in case we are dealing with an authorization client.
     *
     * @since 2.15.0
     */
    public static final String FIELD_TOKEN_STORAGE_SCOPE = "tokenStorageScope";

    /**
     * Name of the property indicating if the ID token should be added or not to the logout request.
     *
     * @since 2.18.0
     */
    public static final String FIELD_SKIP_LOGOUT_ID_TOKEN = "skipLogoutIdToken";

    /**
     * Name of the property indicating if users should be authenticated from a token set in an HTTP header of the
     * request (by an authenticating gateway in front of XWiki, for example).
     *
     * @since 2.32.0
     */
    public static final String FIELD_HEADER_TOKEN_ENABLED = "headerTokenEnabled";

    /**
     * Name of the property containing the name of the HTTP header containing the token.
     *
     * @since 2.32.0
     */
    public static final String FIELD_HEADER_TOKEN_NAME = "headerTokenName";

    /**
     * Name of the property containing the URI of the JSON Web Key Set used to verify the signature of the token.
     *
     * @since 2.32.0
     */
    public static final String FIELD_HEADER_TOKEN_JWKS_URI = "headerTokenJWKSURI";

    /**
     * Name of the property containing the expected issuer of the token.
     *
     * @since 2.32.0
     */
    public static final String FIELD_HEADER_TOKEN_ISSUER = "headerTokenIssuer";

    /**
     * Name of the property containing the accepted audiences of the token.
     *
     * @since 2.32.0
     */
    public static final String FIELD_HEADER_TOKEN_AUDIENCE = "headerTokenAudience";

    /**
     * Name of the property containing the accepted algorithms of the token signature.
     *
     * @since 2.32.0
     */
    public static final String FIELD_HEADER_TOKEN_ALGORITHMS = "headerTokenAlgorithms";

    /**
     * Name of the property containing the issuer to associate with the users authenticated from the token, in place of
     * the issuer of the token.
     *
     * @since 2.32.0
     */
    public static final String FIELD_HEADER_TOKEN_USER_ISSUER = "headerTokenUserIssuer";

    /**
     * Defines where OIDC tokens should be stored.
     *
     * @since 2.15.0
     */
    public enum TokenStorageScope
    {
        /**
         * Tokens should not be stored.
         */
        NONE,
        /**
         * Tokens should be saved at the wiki level.
         */
        WIKI,
        /**
         * Tokens should be saved in each user profile.
         */
        USER
    }

    /**
     * The default token storage method.
     *
     * @since 2.15.0
     */
    public static final TokenStorageScope DEFAULT_TOKEN_STORAGE = TokenStorageScope.NONE;

    private static final String LIST_SPLIT_REGEX = "(\\r?\\n|,|\\|)";

    private static final String JOIN_CHAR = "\n";

    private final BaseObject xobject;

    /**
     * @param xobject the actual XWiki object
     */
    public OIDCClientConfiguration(BaseObject xobject)
    {
        this.xobject = xobject;
    }

    private List<String> getList(String property)
    {
        String value = this.xobject.getStringValue(property);

        if (StringUtils.isEmpty(value)) {
            return null;
        }

        return Arrays.asList(value.split(LIST_SPLIT_REGEX));
    }

    /**
     * @return the configuration name
     */
    public String getConfigurationName()
    {
        return this.xobject.getStringValue(FIELD_CONFIGURATION_NAME);
    }

    /**
     * @param configurationName the configuration name
     */
    public void setConfigurationName(String configurationName)
    {
        this.xobject.setStringValue(FIELD_CONFIGURATION_NAME, configurationName);
    }

    /**
     * @return the group claim
     */
    public String getGroupClaim()
    {
        return this.xobject.getStringValue(FIELD_CLAIM_GROUP);
    }

    /**
     * @param groupClaim the group claim
     */
    public void setGroupClaim(String groupClaim)
    {
        this.xobject.setStringValue(FIELD_CLAIM_GROUP, groupClaim);
    }

    /**
     * @return the group mapping
     */
    public List<String> getGroupMapping()
    {
        return getList(FIELD_GROUP_MAPPING);
    }

    /**
     * @param groupMapping the group mapping
     */
    public void setGroupMapping(List<String> groupMapping)
    {
        this.xobject.setLargeStringValue(FIELD_GROUP_MAPPING, String.join(JOIN_CHAR, groupMapping));
    }

    /**
     * @return the regex of groups to be synchronized if no explicit mapping is present.
     * @since 2.19.0
     */
    public String getGroupMappingInclude()
    {
        return StringUtils.trimToNull(this.xobject.getLargeStringValue(FIELD_GROUP_MAPPING_INCLUDE));
    }

    /**
     * @param groupMappingInclude the regex of groups to be synchronized if no explicit mapping is present.
     * @since 2.19.0
     */
    public void setGroupMappingInclude(String groupMappingInclude)
    {
        this.xobject.setLargeStringValue(FIELD_GROUP_MAPPING_INCLUDE, groupMappingInclude);
    }

    /**
     * @return the regex of groups to be excluded from synchronization if no explicit mapping is present.
     * @since 2.19.0
     */
    public String getGroupMappingExclude()
    {
        return StringUtils.trimToNull(this.xobject.getLargeStringValue(FIELD_GROUP_MAPPING_EXCLUDE));
    }

    /**
     * @param groupMappingExclude the regex of groups to be excluded from synchronization if no explicit mapping is
     *            present.
     * @since 2.19.0
     */
    public void setGroupMappingExclude(String groupMappingExclude)
    {
        this.xobject.setLargeStringValue(FIELD_GROUP_MAPPING_EXCLUDE, groupMappingExclude);
    }

    /**
     * @return the allowed groups
     */
    public List<String> getAllowedGroups()
    {
        return getList(FIELD_ALLOWED_GROUPS);
    }

    /**
     * @param allowedGroups the allowed groups
     */
    public void setAllowedGroups(List<String> allowedGroups)
    {
        this.xobject.setLargeStringValue(FIELD_ALLOWED_GROUPS, String.join(JOIN_CHAR, allowedGroups));
    }

    /**
     * @return the forbidden groups
     */
    public List<String> getForbiddenGroups()
    {
        return getList(FIELD_FORBIDDEN_GROUPS);
    }

    /**
     * @param forbiddenGroups the forbidden groups
     */
    public void setForbiddenGroups(List<String> forbiddenGroups)
    {
        this.xobject.setLargeStringValue(FIELD_FORBIDDEN_GROUPS, String.join(JOIN_CHAR, forbiddenGroups));
    }

    /**
     * @return the user subject formatter
     */
    public String getUserSubjectFormatter()
    {
        return this.xobject.getStringValue(FIELD_FORMATTER_USER_SUBJECT);
    }

    /**
     * @param userSubjectFormatter the user subject formatter
     */
    public void setUserSubjectFormatter(String userSubjectFormatter)
    {
        this.xobject.setStringValue(FIELD_FORMATTER_USER_SUBJECT, userSubjectFormatter);
    }

    /**
     * @return the user subject forbidden pattern
     * @since 2.23.0
     */
    public String getUserSubjectForbiddenPattern()
    {
        return this.xobject.getStringValue(FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_PATTERN);
    }

    /**
     * @param userSubjectFormatterForbiddenPattern the forbidden pattern to set
     * @since 2.23.0
     */
    public void setUserSubjectForbiddenPattern(String userSubjectFormatterForbiddenPattern)
    {
        this.xobject.setStringValue(FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_PATTERN,
            userSubjectFormatterForbiddenPattern);
    }

    /**
     * @return the user subject forbidden pattern
     * @since 2.23.0
     */
    public String getUserSubjectForbiddenReplacement()
    {
        return this.xobject.getStringValue(FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_REPLACEMENT);
    }

    /**
     * @param userSubjectFormatterForbiddenReplacement the user subject forbidden pattern
     * @since 2.23.0
     */
    public void setUserSubjectForbiddenReplacement(String userSubjectFormatterForbiddenReplacement)
    {
        this.xobject.setStringValue(FIELD_FORMATTER_USER_SUBJECT_FORBIDDEN_REPLACEMENT,
            userSubjectFormatterForbiddenReplacement);
    }

    /**
     * @return the username formatter
     */
    public String getUserNameFormatter()
    {
        return this.xobject.getStringValue(FIELD_FORMATTER_USER_NAME);
    }

    /**
     * @param userNameFormatter the username formatter
     */
    public void setUserNameFormatter(String userNameFormatter)
    {
        this.xobject.setStringValue(FIELD_FORMATTER_USER_NAME, userNameFormatter);
    }

    /**
     * @return the username forbidden pattern
     * @since 2.23.0
     */
    public String getUserNameForbiddenPattern()
    {
        return this.xobject.getStringValue(FIELD_FORMATTER_USER_NAME_FORBIDDEN_PATTERN);
    }

    /**
     * @param userNameFormatterForbiddenPattern the username forbidden pattern to set
     * @since 2.23.0
     */
    public void setUserNameForbiddenPattern(String userNameFormatterForbiddenPattern)
    {
        this.xobject.setStringValue(FIELD_FORMATTER_USER_NAME_FORBIDDEN_PATTERN, userNameFormatterForbiddenPattern);
    }

    /**
     * @return the username forbidden pattern
     * @since 2.23.0
     */
    public String getUserNameForbiddenReplacement()
    {
        return this.xobject.getStringValue(FIELD_FORMATTER_USER_NAME_FORBIDDEN_REPLACEMENT);
    }

    /**
     * @param userNameFormatterForbiddenReplacement the username forbidden pattern
     * @since 2.23.0
     */
    public void setUserNameForbiddenReplacement(String userNameFormatterForbiddenReplacement)
    {
        this.xobject.setStringValue(FIELD_FORMATTER_USER_NAME_FORBIDDEN_REPLACEMENT,
            userNameFormatterForbiddenReplacement);
    }

    /**
     * @return the user mapping
     */
    public List<String> getUserMapping()
    {
        return getList(FIELD_USER_MAPPING);
    }

    /**
     * @param userMapping the user mapping
     */
    public void setUserMapping(List<String> userMapping)
    {
        this.xobject.setLargeStringValue(FIELD_USER_MAPPING, String.join(JOIN_CHAR, userMapping));
    }

    /**
     * @return the OIDC provider
     * @since 2.26.0
     */
    public String getProvider()
    {
        return this.xobject.getStringValue(FIELD_PROVIDER);
    }

    /**
     * @param provider the OIDC provider
     * @since 2.26.0
     */
    public void setProvider(String provider)
    {
        this.xobject.setStringValue(FIELD_PROVIDER, provider);
    }

    /**
     * @return the XWiki provider
     * @deprecated use {@link #getProvider()} instead
     */
    @Deprecated(since = "2.26.0")
    public String getXWikiProvider()
    {
        return this.xobject.getStringValue(FIELD_XWIKI_PROVIDER);
    }

    /**
     * @param xwikiProvider the XWiki provider
     * @deprecated use {@link #setProvider(String)} instead
     */
    @Deprecated(since = "2.26.0")
    public void setXWikiProvider(String xwikiProvider)
    {
        this.xobject.setStringValue(FIELD_XWIKI_PROVIDER, xwikiProvider);
    }

    /**
     * @return the discovery endpoint
     * @since 2.26.0
     */
    public String getDiscoveryEndpoint()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_DISCOVERY);
    }

    /**
     * @param discoveryEndpoint the discovery endpoint
     * @since 2.26.0
     */
    public void setDiscoveryEndpoint(String discoveryEndpoint)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_DISCOVERY, discoveryEndpoint);
    }

    /**
     * @return the authorization endpoint
     */
    public String getAuthorizationEndpoint()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_AUTHORIZATION);
    }

    /**
     * @param authorizationEndpoint the authorization endpoint
     */
    public void setAuthorizationEndpoint(String authorizationEndpoint)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_AUTHORIZATION, authorizationEndpoint);
    }

    /**
     * @return the token endpoint
     */
    public String getTokenEndpoint()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_TOKEN);
    }

    /**
     * @param tokenEndpoint the token endpoint
     */
    public void setTokenEndpoint(String tokenEndpoint)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_TOKEN, tokenEndpoint);
    }

    /**
     * @return the user info endpoint
     */
    public String getUserInfoEndpoint()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_USERINFO);
    }

    /**
     * @param userInfoEndpoint the user info endpoint
     */
    public void setUserInfoEndpoint(String userInfoEndpoint)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_USERINFO, userInfoEndpoint);
    }

    /**
     * @return the logout endpoint
     */
    public String getLogoutEndpoint()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_LOGOUT);
    }

    /**
     * @param logoutEndpoint the logout endpoint
     */
    public void setLogoutEndpoint(String logoutEndpoint)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_LOGOUT, logoutEndpoint);
    }

    /**
     * @return the client id
     */
    public String getClientId()
    {
        return this.xobject.getStringValue(FIELD_CLIENT_ID);
    }

    /**
     * @param clientId the client id
     */
    public void setClientId(String clientId)
    {
        this.xobject.setStringValue(FIELD_CLIENT_ID, clientId);
    }

    /**
     * @return the client secret
     */
    public String getClientSecret()
    {
        return this.xobject.getStringValue(FIELD_CLIENT_SECRET);
    }

    /**
     * @param clientSecret the client secret
     */
    public void setClientSecret(String clientSecret)
    {
        this.xobject.setStringValue(FIELD_CLIENT_SECRET, clientSecret);
    }

    /**
     * @return the token endpoint authentication method
     * @since 2.16.0
     */
    public String getTokenEndpointAuthMethod()
    {
        String value = xobject.getStringValue(FIELD_ENDPOINT_TOKEN_METHOD);
        if (StringUtils.isNotBlank(value)) {
            return value;
        } else {
            return DEFAULT_TOKEN_ENDPOINT_METHOD;
        }
    }

    /**
     * @return the token endpoint authentication method
     * @deprecated use {@link #getTokenEndpointAuthMethod()} instead
     */
    public String getTokenEndpointMethod()
    {
        return getTokenEndpointAuthMethod();
    }

    /**
     * @param tokenEndpointMethod the token endpoint method
     */
    public void setTokenEndpointMethod(String tokenEndpointMethod)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_TOKEN_METHOD, tokenEndpointMethod);
    }

    /**
     * @return the user info endpoint method
     */
    public String getUserInfoEndpointMethod()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_USERINFO_METHOD);
    }

    /**
     * @param userInfoEndpointMethod the user info endpoint method
     */
    public void setUserInfoEndpointMethod(String userInfoEndpointMethod)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_USERINFO_METHOD, userInfoEndpointMethod);
    }

    /**
     * @return the user info endpoint headers
     */
    public List<String> getUserInfoEndpointHeaders()
    {
        return getList(FIELD_ENDPOINT_USERINFO_HEADERS);
    }

    /**
     * @param userInfoEndpointHeaders the user info endpoint headers
     */
    public void setUserInfoEndpointHeaders(List<String> userInfoEndpointHeaders)
    {
        this.xobject.setLargeStringValue(FIELD_ENDPOINT_USERINFO_HEADERS,
            String.join(JOIN_CHAR, userInfoEndpointHeaders));
    }

    /**
     * @return the logout endpoint method
     */
    public String getLogoutEndpointMethod()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_LOGOUT_METHOD);
    }

    /**
     * @param logoutEndpointMethod the logout endpoint method
     */
    public void setLogoutEndpointMethod(String logoutEndpointMethod)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_LOGOUT_METHOD, logoutEndpointMethod);
    }

    /**
     * @return the register endpoint token
     * @since 2.4.0
     */
    public String getRegisterEndpointToken()
    {
        return this.xobject.getStringValue(FIELD_ENDPOINT_REGISTER_TOKEN);
    }

    /**
     * @param registerEndpointToken the register endpoint token
     * @since 2.4.0
     */
    public void setRegisterEndpointToken(String registerEndpointToken)
    {
        this.xobject.setStringValue(FIELD_ENDPOINT_REGISTER_TOKEN, registerEndpointToken);
    }

    /**
     * @return true if the client configuration should be skipped
     */
    public boolean isSkipped()
    {
        return (this.xobject.getIntValue(FIELD_SKIPPED, 0) == 1);
    }

    /**
     * @param isSkipped whether the client configuration should be skipped
     */
    public void setIsSkipped(boolean isSkipped)
    {
        this.xobject.setIntValue(FIELD_SKIPPED, (isSkipped) ? 1 : 0);
    }

    /**
     * @return true if it's allowed to use the standard authenticator
     * @since 2.24.0
     */
    public boolean isTryLocal()
    {
        return (this.xobject.getIntValue(FIELD_TRY_LOCAL, 1) != 0);
    }

    /**
     * @param tryLocal if it's allowed to use the standard authenticator
     * @since 2.24.0
     */
    public void setTryLocal(boolean tryLocal)
    {
        this.xobject.setIntValue(FIELD_TRY_LOCAL, (tryLocal) ? 1 : 0);
    }

    /**
     * @return the scope
     */
    public List<String> getScope()
    {
        return getList(FIELD_SCOPE);
    }

    /**
     * @param scope the scope
     */
    public void setScope(List<String> scope)
    {
        this.xobject.setStringValue(FIELD_SCOPE, String.join(JOIN_CHAR, scope));
    }

    /**
     * @return the response type
     * @since 2.7.0
     */
    public List<String> getResponseType()
    {
        return getList(FIELD_RESPONSE_TYPE);
    }

    /**
     * @param responseType the response type
     * @since 2.7.0
     */
    public void setResponseType(List<String> responseType)
    {
        this.xobject.setStringValue(FIELD_RESPONSE_TYPE, String.join(JOIN_CHAR, responseType));
    }

    /**
     * @return the id token claims
     */
    public List<String> getIdTokenClaims()
    {
        return getList(FIELD_CLAIMS_ID_TOKEN);
    }

    /**
     * @param idTokenClaims the id token claims
     */
    public void setIdTokenClaims(List<String> idTokenClaims)
    {
        this.xobject.setLargeStringValue(FIELD_CLAIMS_ID_TOKEN, String.join(JOIN_CHAR, idTokenClaims));
    }

    /**
     * @return the user info claims
     */
    public List<String> getUserInfoClaims()
    {
        return getList(FIELD_CLAIMS_USER_INFO);
    }

    /**
     * @param userInfoClaims the user info claims
     */
    public void setUserInfoClaims(List<String> userInfoClaims)
    {
        this.xobject.setLargeStringValue(FIELD_CLAIMS_USER_INFO, String.join(JOIN_CHAR, userInfoClaims));
    }

    /**
     * @return the id token and user info claims in a single json
     * @since 2.8.0
     */
    public String getClaims()
    {
        return this.xobject.getLargeStringValue(FIELD_CLAIMS);
    }

    /**
     * @param claims the id token and user info claims in a single json
     * @since 2.8.0
     */
    public void setClaims(String claims)
    {
        this.xobject.setLargeStringValue(FIELD_CLAIMS, claims);
    }

    /**
     * @return the user info refresh rate
     */
    public Integer getUserInfoRefreshRate()
    {
        int value = this.xobject.getIntValue(FIELD_USER_INFO_REFRESH_RATE, -1);

        return value < 0 ? null : value;
    }

    /**
     * @return true if the client configuration should be skipped
     * @since 2.9.0
     */
    public Boolean getUserInfoSkip()
    {
        Integer userInfoSkip = this.xobject.getIntValue(FIELD_USER_INFO_SKIP, -1);

        Boolean skip = null;
        if (userInfoSkip == 0) {
            skip = Boolean.TRUE;
        } else if (userInfoSkip == 1) {
            skip = Boolean.FALSE;
        }

        return skip;
    }

    /**
     * @param userInfoRefreshRate the user info refresh rate
     */
    public void setUserInfoRefreshRate(int userInfoRefreshRate)
    {
        this.xobject.setIntValue(FIELD_USER_INFO_REFRESH_RATE, userInfoRefreshRate);
    }

    /**
     * @return true if the user should be enabled at creation
     * @since 2.5.0
     */
    public boolean getEnableUser()
    {
        return (this.xobject.getIntValue(FIELD_ENABLE_USER, 1) == 1);
    }

    /**
     * @param enableUser true if the user should be enabled at creation
     * @since 2.5.0
     */
    public void setEnableUser(boolean enableUser)
    {
        this.xobject.setIntValue(FIELD_ENABLE_USER, enableUser ? 1 : 0);
    }

    /**
     * @return true if a user account should be created automatically when authenticating via OIDC for the first time
     * @since 2.30.0
     */
    public boolean isCreateUser()
    {
        return (this.xobject.getIntValue(FIELD_CREATE_USER, 1) == 1);
    }

    /**
     * @param createUser true if a user account should be created automatically when authenticating via OIDC for the
     *            first time
     * @since 2.30.0
     */
    public void setCreateUser(boolean createUser)
    {
        this.xobject.setIntValue(FIELD_CREATE_USER, createUser ? 1 : 0);
    }

    /**
     * @return the url to be redirected after logout.
     * @since 2.13.2
     */
    public String getAfterLogoutURL()
    {
        return this.xobject.getStringValue(FIELD_AFTER_LOGOUT_URL);
    }

    /**
     * @param url the url to redirect to after logout.
     * @since 2.13.2
     */
    public void setAfterLogoutURL(String url)
    {
        this.xobject.setStringValue(FIELD_AFTER_LOGOUT_URL, StringUtils.trimToEmpty(url));
    }

    /**
     * @return the storage scope of the token
     * @since 2.15.0
     */
    public TokenStorageScope getTokenStorageScope()
    {
        try {
            return TokenStorageScope.valueOf(xobject.getStringValue(FIELD_TOKEN_STORAGE_SCOPE));
        } catch (IllegalArgumentException e) {
            return DEFAULT_TOKEN_STORAGE;
        }
    }

    /**
     * @param tokenStorageScope where tokens should be stored
     * @since 2.15.0
     */
    public void setTokenStorageScope(TokenStorageScope tokenStorageScope)
    {
        this.xobject.setStringValue(FIELD_TOKEN_STORAGE_SCOPE, tokenStorageScope.name());
    }

    /**
     * @return {@code true} if the ID Token should be skipped at logout, or {@code false} otherwise.
     * @since 2.18.0
     */
    public boolean isIdTokenSkippedFromLogout()
    {
        return (this.xobject.getIntValue(FIELD_SKIP_LOGOUT_ID_TOKEN, 0) == 1);
    }

    /**
     * @return true if users should be authenticated from a token set in an HTTP header of the request, {@code null}
     *     if not set
     * @since 2.32.0
     */
    public Boolean getHeaderTokenEnabled()
    {
        int value = this.xobject.getIntValue(FIELD_HEADER_TOKEN_ENABLED, -1);

        return value < 0 ? null : value == 1;
    }

    /**
     * @param enabled true if users should be authenticated from a token set in an HTTP header of the request,
     *     {@code null} to unset it
     * @since 2.32.0
     */
    public void setHeaderTokenEnabled(Boolean enabled)
    {
        if (enabled == null) {
            this.xobject.removeField(FIELD_HEADER_TOKEN_ENABLED);
        } else {
            this.xobject.setIntValue(FIELD_HEADER_TOKEN_ENABLED, enabled ? 1 : 0);
        }
    }

    /**
     * @return the name of the HTTP header containing the token
     * @since 2.32.0
     */
    public String getHeaderTokenName()
    {
        return this.xobject.getStringValue(FIELD_HEADER_TOKEN_NAME);
    }

    /**
     * @param name the name of the HTTP header containing the token
     * @since 2.32.0
     */
    public void setHeaderTokenName(String name)
    {
        this.xobject.setStringValue(FIELD_HEADER_TOKEN_NAME, name);
    }

    /**
     * @return the URI of the JSON Web Key Set used to verify the signature of the token
     * @since 2.32.0
     */
    public String getHeaderTokenJWKSURI()
    {
        return this.xobject.getStringValue(FIELD_HEADER_TOKEN_JWKS_URI);
    }

    /**
     * @param jwksURI the URI of the JSON Web Key Set used to verify the signature of the token
     * @since 2.32.0
     */
    public void setHeaderTokenJWKSURI(String jwksURI)
    {
        this.xobject.setStringValue(FIELD_HEADER_TOKEN_JWKS_URI, jwksURI);
    }

    /**
     * @return the expected issuer of the token
     * @since 2.32.0
     */
    public String getHeaderTokenIssuer()
    {
        return this.xobject.getStringValue(FIELD_HEADER_TOKEN_ISSUER);
    }

    /**
     * @param issuer the expected issuer of the token
     * @since 2.32.0
     */
    public void setHeaderTokenIssuer(String issuer)
    {
        this.xobject.setStringValue(FIELD_HEADER_TOKEN_ISSUER, issuer);
    }

    /**
     * @return the accepted audiences of the token
     * @since 2.32.0
     */
    public List<String> getHeaderTokenAudience()
    {
        return getList(FIELD_HEADER_TOKEN_AUDIENCE);
    }

    /**
     * @param audience the accepted audiences of the token
     * @since 2.32.0
     */
    public void setHeaderTokenAudience(List<String> audience)
    {
        this.xobject.setLargeStringValue(FIELD_HEADER_TOKEN_AUDIENCE, String.join(JOIN_CHAR, audience));
    }

    /**
     * @return the accepted algorithms of the token signature
     * @since 2.32.0
     */
    public List<String> getHeaderTokenAlgorithms()
    {
        return getList(FIELD_HEADER_TOKEN_ALGORITHMS);
    }

    /**
     * @param algorithms the accepted algorithms of the token signature
     * @since 2.32.0
     */
    public void setHeaderTokenAlgorithms(List<String> algorithms)
    {
        this.xobject.setLargeStringValue(FIELD_HEADER_TOKEN_ALGORITHMS, String.join(JOIN_CHAR, algorithms));
    }

    /**
     * @return the issuer to associate with the users authenticated from the token, in place of the issuer of the token
     * @since 2.32.0
     */
    public String getHeaderTokenUserIssuer()
    {
        return this.xobject.getStringValue(FIELD_HEADER_TOKEN_USER_ISSUER);
    }

    /**
     * @param userIssuer the issuer to associate with the users authenticated from the token, in place of the issuer of
     *     the token
     * @since 2.32.0
     */
    public void setHeaderTokenUserIssuer(String userIssuer)
    {
        this.xobject.setStringValue(FIELD_HEADER_TOKEN_USER_ISSUER, userIssuer);
    }
}
