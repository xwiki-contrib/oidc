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

import java.io.IOException;
import java.lang.reflect.Type;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpSession;

import org.apache.commons.collections4.CollectionUtils;
import org.apache.commons.collections4.SetUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.joda.time.LocalDateTime;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.configuration.ConfigurationSource;
import org.xwiki.container.Container;
import org.xwiki.container.Request;
import org.xwiki.container.Session;
import org.xwiki.container.servlet.ServletSession;
import org.xwiki.context.Execution;
import org.xwiki.context.ExecutionContext;
import org.xwiki.contrib.oidc.OAuth2Exception;
import org.xwiki.contrib.oidc.OAuth2TokenStore;
import org.xwiki.contrib.oidc.OIDCIdToken;
import org.xwiki.contrib.oidc.OIDCUserInfo;
import org.xwiki.contrib.oidc.auth.internal.endpoint.BackChannelLogoutOIDCEndpoint;
import org.xwiki.contrib.oidc.auth.internal.endpoint.CallbackOIDCEndpoint;
import org.xwiki.contrib.oidc.auth.internal.session.ClientProviders;
import org.xwiki.contrib.oidc.auth.internal.session.ClientProviders.ClientProvider;
import org.xwiki.contrib.oidc.auth.store.OIDCClientConfigurationStore;
import org.xwiki.contrib.oidc.auth.store.OIDCClientsConfigurationStore;
import org.xwiki.contrib.oidc.internal.NimbusOAuth2Token;
import org.xwiki.contrib.oidc.internal.OIDCConfiguration;
import org.xwiki.contrib.oidc.provider.internal.OIDCManager;
import org.xwiki.contrib.oidc.provider.internal.endpoint.AuthorizationOIDCEndpoint;
import org.xwiki.contrib.oidc.provider.internal.endpoint.LogoutOIDCEndpoint;
import org.xwiki.contrib.oidc.provider.internal.endpoint.RegisterAddOIDCEndpoint;
import org.xwiki.contrib.oidc.provider.internal.endpoint.TokenOIDCEndpoint;
import org.xwiki.contrib.oidc.provider.internal.endpoint.UserInfoOIDCEndpoint;
import org.xwiki.contrib.oidc.provider.internal.util.OIDCErrors;
import org.xwiki.contrib.usercommon.formatter.UserFormatterFactory;
import org.xwiki.instance.InstanceIdManager;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.properties.ConverterManager;
import org.xwiki.query.QueryException;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.GeneralException;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCClaimsRequest;
import com.nimbusds.openid.connect.sdk.OIDCScopeValue;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSetRequest;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.ApplicationType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformationResponse;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientRegistrationRequest;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.user.api.XWikiUser;
import com.xpn.xwiki.web.XWikiServletRequest;

import net.minidev.json.JSONObject;

/**
 * Various OpenID Connect authenticator configurations.
 *
 * @version $Id$
 */
@Component(roles = OIDCClientConfiguration.class)
@Singleton
public class OIDCClientConfiguration extends OIDCConfiguration
{
    /**
     * The ways to send the RP-initiated logout request to the provider.
     *
     * @version $Id$
     * @since 2.31.0
     */
    public enum LogoutMethod
    {
        /**
         * The browser is redirected to the provider logout endpoint.
         */
        GET,

        /**
         * The browser submits a form to the provider logout endpoint.
         */
        POST,

        /**
         * XWiki sends a POST request to the provider logout endpoint, without involving the browser.
         * <p>
         * This is <strong>not</strong> part of the OpenID Connect RP-Initiated Logout specification: the provider
         * usually identifies the session to end through the cookies the browser sends, which a request coming from
         * XWiki does not have. It only works with providers which end the session indicated by the ID token passed as
         * {@code id_token_hint}.
         */
        SERVER
    }

    public class GroupMapping
    {
        private final Map<String, Set<String>> xwikiMapping;

        private final Map<String, Set<String>> providerMapping;

        public GroupMapping(int size)
        {
            this.xwikiMapping = new HashMap<>(size);
            this.providerMapping = new HashMap<>(size);
        }

        public Set<String> fromXWiki(String xwikiGroup)
        {
            return this.xwikiMapping.get(xwikiGroup);
        }

        public Set<String> fromProvider(String providerGroup)
        {
            return this.providerMapping.get(providerGroup);
        }

        public Map<String, Set<String>> getXWikiMapping()
        {
            return this.xwikiMapping;
        }

        public Map<String, Set<String>> getProviderMapping()
        {
            return this.providerMapping;
        }
    }

    public static final String SESSION = "oidc";

    @Deprecated(since = "2.4.0")
    private static final String PROP_XWIKIPROVIDER = "oidc.xwikiprovider";

    /**
     * @since 2.26.0
     */
    public static final String PROP_PROVIDER = "oidc.provider";

    /**
     * Whether the user is asked which provider to use when neither the provider nor the authorization endpoint is
     * configured ({@code false} by default). The user can then pick any provider, so this is only meant for tests.
     *
     * @since 2.32.0
     */
    public static final String PROP_ASKPROVIDER = "oidc.askProvider";

    public static final String PROP_USER_NAMEFORMATER = "oidc.user.nameFormater";

    /**
     * @since 2.23.0
     */
    public static final String PROP_USER_NAMEFORBIDDENPATTERN = "oidc.user.nameForbiddenPattern";

    /**
     * @since 2.23.0
     */
    public static final String PROP_USER_NAMEFORBIDDENREPLACEMENT = "oidc.user.nameForbiddenReplacement";

    public static final String DEFAULT_USER_NAMEFORMATER =
        "${oidc.issuer.host._clean}-${oidc.user.preferredUsername._clean}";

    /**
     * @since 1.11
     */
    public static final String PROP_USER_SUBJECTFORMATER = "oidc.user.subjectFormater";

    /**
     * @since 2.23.0
     */
    public static final String PROP_USER_SUBJECTFORBIDDENREPLACEMENT = "oidc.user.subjectForbiddenReplacement";

    /**
     * @since 2.23.0
     */
    public static final String PROP_USER_SUBJECTFORBIDDENPATTERN = "oidc.user.subjectForbiddenPattern";

    /**
     * @since 1.18
     */
    public static final String PROP_USER_MAPPING = "oidc.user.mapping";

    /**
     * @since 1.11
     */
    public static final String DEFAULT_USER_SUBJECTFORMATER = "${oidc.user.subject}";

    /**
     * @since 1.36.0
     */
    public static final String PROP_USER_OWNPROFILERIGHTS = "oidc.user.ownProfileRights";

    /**
     * @since 1.36.0
     */
    public static final String DEFAULT_USER_OWNPROFILERIGHTS = "edit";

    public static final String PROPPREFIX_ENDPOINT = "oidc.endpoint.";

    /**
     * The endpoint from which the provider metadata is downloaded. Generally only needed when the provider does not
     * expose it at the standard location relative to its issuer URL.
     *
     * @since 2.26.0
     */
    public static final String PROP_ENDPOINT_DISCOVERY = PROPPREFIX_ENDPOINT + "discovery";

    public static final String PROP_ENDPOINT_AUTHORIZATION = PROPPREFIX_ENDPOINT + AuthorizationOIDCEndpoint.HINT;

    public static final String PROP_ENDPOINT_TOKEN = PROPPREFIX_ENDPOINT + TokenOIDCEndpoint.HINT;

    public static final String PROP_ENDPOINT_USERINFO = PROPPREFIX_ENDPOINT + UserInfoOIDCEndpoint.HINT;

    /**
     * @since 1.21
     */
    public static final String PROP_ENDPOINT_LOGOUT = PROPPREFIX_ENDPOINT + "logout";

    public static final String PROP_CLIENTID = "oidc.clientid";

    /**
     * @since 1.13
     */
    public static final String PROP_SECRET = "oidc.secret";

    public static final String PROP_SKIPPED = "oidc.skipped";

    /**
     * The maximum time to wait for the connection to a provider endpoint to be established, in milliseconds, 0 for no
     * limit.
     *
     * @since 2.29.0
     */
    public static final String PROP_HTTP_CONNECT_TIMEOUT = "oidc.http.connectTimeout";

    /**
     * The maximum time to wait for a provider endpoint to answer, in milliseconds, 0 for no limit.
     *
     * @since 2.29.0
     */
    public static final String PROP_HTTP_READ_TIMEOUT = "oidc.http.readTimeout";

    /**
     * @since 2.24.0
     */
    public static final String PROP_TRYLOCAL = "oidc.tryLocal";

    /**
     * Whether to silently restart the authentication (without any user interaction) of a user coming back after the
     * HTTP session expired.
     *
     * @since 2.33.0
     */
    public static final String PROP_SILENT_REAUTHENTICATION = "oidc.silentReauthentication";

    /**
     * How long after the last authentication a silent re-authentication is still attempted, in seconds.
     *
     * @since 2.33.0
     */
    public static final String PROP_SILENT_REAUTHENTICATION_COOKIE_MAXAGE = "oidc.silentReauthentication.cookieMaxAge";

    /**
     * @since 1.13
     */
    public static final String PROP_ENDPOINT_TOKEN_AUTH_METHOD =
        PROPPREFIX_ENDPOINT + TokenOIDCEndpoint.HINT + ".auth_method";

    /**
     * @since 1.13
     */
    public static final String PROP_ENDPOINT_USERINFO_METHOD =
        PROPPREFIX_ENDPOINT + UserInfoOIDCEndpoint.HINT + ".method";

    /**
     * @since 1.22
     */
    public static final String PROP_ENDPOINT_USERINFO_HEADERS =
        PROPPREFIX_ENDPOINT + UserInfoOIDCEndpoint.HINT + ".headers";

    /**
     * @since 1.21
     */
    public static final String PROP_ENDPOINT_LOGOUT_METHOD = PROPPREFIX_ENDPOINT + LogoutOIDCEndpoint.HINT + ".method";

    /**
     * @since 2.4.0
     */
    public static final String PROP_ENDPOINT_RESGISTER_TOKEN =
        PROPPREFIX_ENDPOINT + RegisterAddOIDCEndpoint.HINT + ".token";

    /**
     * @since 1.12
     */
    public static final String PROP_USERINFOREFRESHRATE = "oidc.userinforefreshrate";

    /**
     * @since 1.16
     */
    public static final String PROP_SCOPE = "oidc.scope";

    /**
     * @since 2.7.0
     */
    public static final String PROP_RESPONSE_TYPE = "oidc.response_type";

    /**
     * @since 2.6.0
     */
    public static final String PROP_CLAIMS = "oidc.claims";

    public static final String PROP_USERINFOCLAIMS = "oidc.userinfoclaims";

    /**
     * @since 2.9.0
     */
    public static final String PROP_USERINFO_SKIP = "oidc.userinfo.skip";

    public static final List<String> DEFAULT_USERINFOCLAIMS = Arrays.asList(OIDCUserInfo.CLAIM_XWIKI_ACCESSIBILITY,
        OIDCUserInfo.CLAIM_XWIKI_COMPANY, OIDCUserInfo.CLAIM_XWIKI_DISPLAYHIDDENDOCUMENTS,
        OIDCUserInfo.CLAIM_XWIKI_EDITOR, OIDCUserInfo.CLAIM_XWIKI_USERTYPE);

    public static final String PROP_IDTOKENCLAIMS = "oidc.idtokenclaims";

    public static final List<String> DEFAULT_IDTOKENCLAIMS = Arrays.asList(OIDCIdToken.CLAIM_XWIKI_INSTANCE_ID);

    /**
     * @since 1.10
     */
    public static final String PROP_GROUPS_MAPPING = "oidc.groups.mapping";

    /**
     * @since 2.19.0
     */
    public static final String PROP_GROUPS_MAPPING_INCLUDE = "oidc.groups.mapping.include";

    /**
     * @since 2.19.0
     */
    public static final String PROP_GROUPS_MAPPING_EXCLUDE = "oidc.groups.mapping.exclude";

    /**
     * @since 1.10
     */
    public static final String PROP_GROUPS_ALLOWED = "oidc.groups.allowed";

    /**
     * @since 1.10
     */
    public static final String PROP_GROUPS_FORBIDDEN = "oidc.groups.forbidden";

    /**
     * @since 1.27
     */
    public static final String PROP_GROUPS_PREFIX = "oidc.groups.prefix";

    /**
     * @since 1.27
     */
    public static final String PROP_GROUPS_SEPARATOR = "oidc.groups.separator";

    public static final String PROP_INITIAL_REQUEST = "xwiki.initialRequest";

    public static final String PROP_STATE = "oidc.state";

    /**
     * The OIDC session attribute indicating that the authorization was started without any interaction with the user
     * (the provider was asked to answer right away, with {@code prompt=none}).
     *
     * @since 2.33.0
     */
    public static final String PROP_SESSION_SILENT = "oidc.silent";

    /**
     * @since 2.8.7
     */
    public static final String PROP_NONCE = "oidc.nonce";

    public static final String PROP_SESSION_ACCESSTOKEN = "oidc.accesstoken";

    /**
     * @since 2.22.0
     */
    public static final String PROP_SESSION_REFRESHTOKEN = "oidc.refreshtoken";

    /**
     * @since 2.22.0
     */
    public static final String PROP_SESSION_ACCESSTOKEN_EXPIRATION_TIMESTAMP = "oidc.accesstoken.expirationtimestamp";

    public static final String PROP_SESSION_IDTOKEN = "oidc.idtoken";

    /**
     * @since 2.12.0
     */
    public static final String PROP_SESSION_IDTOKEN_JWT = "oidc.idtokenjwt";

    public static final String PROP_SESSION_USERINFO_EXPORATIONDATE = "oidc.session.userinfoexpirationdate";

    /**
     * The URL to redirect to after logout (optional).
     *
     * @since 2.31.2
     */
    private static final String PROP_LOGOUT_REDIRECT_URL = "oidc.afterLogoutURL";

    /**
     * @since 2.18.0
     */
    public static final String PROP_SKIP_LOGOUT_ID_TOKEN = "oidc.skipLogoutIdToken";

    /**
     * The prefix of the properties used to authenticate users from a token set in an HTTP header of the request (by an
     * authenticating gateway in front of XWiki, for example).
     *
     * @since 2.32.0
     */
    public static final String PROPPREFIX_EXTERNALTOKEN = "oidc.externalToken.";

    /**
     * Enable the authentication of users from a token set in an HTTP header of the request.
     *
     * @since 2.32.0
     */
    public static final String PROP_EXTERNALTOKEN_ENABLED = PROPPREFIX_EXTERNALTOKEN + "enabled";

    /**
     * The name of the HTTP header containing the token, when it's set by a gateway in a header of its own. When not
     * set, the token is read from the standard {@code Authorization: Bearer <token>} header (RFC 6750, OAuth 2.1).
     *
     * @since 2.32.0
     */
    public static final String PROP_EXTERNALTOKEN_HEADER = PROPPREFIX_EXTERNALTOKEN + "header";

    /**
     * The name of the HTTP header containing the token when {@link #PROP_EXTERNALTOKEN_HEADER} is not set.
     *
     * @since 2.32.0
     */
    public static final String DEFAULT_EXTERNALTOKEN_HEADER = "Authorization";

    /**
     * The URI of the JSON Web Key Set containing the public keys used to verify the signature of the token. It must use
     * HTTPS, or be a file; HTTP is only accepted for localhost.
     *
     * @since 2.32.0
     */
    public static final String PROP_EXTERNALTOKEN_JWKSURI = PROPPREFIX_EXTERNALTOKEN + "jwksURI";

    /**
     * The expected issuer ("iss" claim) of the token. Required: no token is accepted without it.
     *
     * @since 2.32.0
     */
    public static final String PROP_EXTERNALTOKEN_ISSUER = PROPPREFIX_EXTERNALTOKEN + "issuer";

    /**
     * The accepted audiences ("aud" claim) of the token. Required: no token is accepted without at least one.
     *
     * @since 2.32.0
     */
    public static final String PROP_EXTERNALTOKEN_AUDIENCE = PROPPREFIX_EXTERNALTOKEN + "audience";

    /**
     * The accepted algorithms of the token signature, among RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 and
     * ES512 (all of them when not set). Any other algorithm (HMAC, EdDSA, etc.) is a configuration error.
     *
     * @since 2.32.0
     */
    public static final String PROP_EXTERNALTOKEN_ALGORITHMS = PROPPREFIX_EXTERNALTOKEN + "algorithms";

    /**
     * The issuer to associate with the users authenticated from the token, in place of the issuer of the token.
     *
     * @since 2.32.0
     */
    public static final String PROP_EXTERNALTOKEN_USERISSUER = PROPPREFIX_EXTERNALTOKEN + "userIssuer";

    private static final String XWIKI_SPACE = "XWiki";

    private static final String XWIKI_GROUP_PREFIX = XWIKI_SPACE + '.';

    private static final Set<String> SAFE_PROPERTIES = SetUtils.hashSet(PROP_SKIPPED);

    /**
     * The name of the property in which the name of the OIDC configuration should be stored.
     *
     * @since 1.30
     */
    public static final String CLIENT_CONFIGURATION_COOKIE_PROPERTY =
        OIDCConfiguration.PREFIX_PROP + "clientConfigurationCookie";

    /**
     * The default name of the cookie in which the OIDC client configuration is defined.
     *
     * @since 1.30
     */
    public static final String DEFAULT_OIDC_CONFIGURATION_COOKIE = "oidcProvider";

    /**
     * The name of the property which stores the name of the default OIDC client configuration.
     *
     * @since 1.30
     */
    public static final String DEFAULT_CLIENT_CONFIGURATION_PROPERTY =
        OIDCConfiguration.PREFIX_PROP + "defaultClientConfiguration";

    /**
     * The name of the property which defines if users should be enabled by default.
     *
     * @since 2.5.0
     */
    public static final String PROP_ENABLE_USER = OIDCConfiguration.PREFIX_PROP + "enableUser";

    /**
     * The name of the property which defines if users should be created automatically when they successfully
     * authenticate via OIDC but do not already have an account.
     *
     * @since 2.30.0
     */
    public static final String PROP_CREATE_USER = OIDCConfiguration.PREFIX_PROP + "createUser";

    /**
     * The name of the session property which defines if the current configuration can be used for authentication.
     *
     * @since 2.15.0
     */
    public static final String PROP_IS_USED_FOR_AUTHENTICATION =
        OIDCConfiguration.PREFIX_PROP + "isUsedForAuthentication";

    /**
     * Default client configuration to use when no configuration is defined.
     *
     * @since 1.30
     */
    public static final String DEFAULT_CLIENT_CONFIGURATION = "default";

    /**
     * Support for PKCE
     *
     * @since 2.20.0
     */
    public static final String PROP_SESSION_CODE_VERIFIER = "oidc.codeverifier";

    /**
     * The OIDC session attribute holding the authorizations started from the session and still waiting for the
     * provider answer, indexed by state.
     *
     * @since 2.29.0
     */
    public static final String PROP_SESSION_PENDING_AUTHORIZATIONS = "oidc.pendingauthorizations";

    /**
     * The OIDC session attribute holding the lock used to make sure that only one authorization at a time is started or
     * completed in a session.
     *
     * @since 2.29.0
     */
    public static final String PROP_SESSION_LOCK = "oidc.lock";

    /**
     * The OIDC session attributes which are not associated with a specific authorization.
     */
    private static final Set<String> SESSION_AUTHORIZATIONS_PROPERTIES =
        Set.of(PROP_SESSION_PENDING_AUTHORIZATIONS, PROP_SESSION_LOCK);

    /**
     * The maximum number of authorizations waiting for the provider answer remembered in a session. The oldest ones are
     * forgotten first, they are the most likely to have been abandoned.
     */
    private static final int MAX_PENDING_AUTHORIZATIONS = 10;

    private static final String CONTEXTPROP_SESSION = "oidc.clientsession";

    @Inject
    private InstanceIdManager instance;

    @Inject
    private OIDCManager manager;

    @Inject
    private Container container;

    @Inject
    private ConverterManager converter;

    @Inject
    private Logger logger;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private OIDCClientConfigurationStore oidcClientConfigurationStore;

    @Inject
    private ClientProviders providers;

    @Inject
    @Named("xwikicfg")
    private ConfigurationSource xwikicfg;

    private Set<String> mandatoryXWikiGroups;

    @Inject
    private OAuth2TokenStore tokenStore;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceResolver;

    @Inject
    private Execution execution;

    @Inject
    private OIDCClientsConfigurationStore clientsConfigurationStore;

    /**
     * Make the configuration use the passed OIDC session instead of the one stored in the HTTP session, for the rest of
     * the current execution context. This is useful when using the configuration from a runnable called when the http
     * session is already gone, or to work on an OIDC session which must not be visible to the following requests.
     *
     * @param oidcSession the session to store in the execution context, {@code null} to use the one stored in the HTTP
     *     session again
     * @since 2.4.0
     */
    public void setContextOIDCSession(Map<String, Object> oidcSession)
    {
        ExecutionContext context = execution.getContext();
        if (context != null) {
            if (oidcSession != null) {
                context.setProperty(OIDCClientConfiguration.CONTEXTPROP_SESSION, oidcSession);
            } else {
                context.removeProperty(OIDCClientConfiguration.CONTEXTPROP_SESSION);
            }
        }
    }

    /**
     * @return the OIDC session stored in the execution context, or {@code null} if the one stored in the HTTP session
     *     is used
     * @since 2.31.0
     */
    public Map<String, Object> getContextOIDCSession()
    {
        ExecutionContext context = this.execution.getContext();

        return context == null ? null : (Map<String, Object>) context.getProperty(CONTEXTPROP_SESSION);
    }

    /**
     * @since 2.4.0
     */
    public Map<String, Object> getOIDCSession(boolean create)
    {
        Map<String, Object> s = getContextOIDCSession();
        if (s != null) {
            return s;
        }

        return getHTTPOIDCSession(create);
    }

    /**
     * @param create true if the OIDC session should be created when it does not exist yet
     * @return the OIDC session stored in the HTTP session, whatever the OIDC session stored in the execution context
     */
    private Map<String, Object> getHTTPOIDCSession(boolean create)
    {
        Session session = this.container.getSession();
        if (session instanceof ServletSession) {
            HttpSession httpSession = ((ServletSession) session).getHttpSession();

            if (httpSession != null) {
                this.logger.trace("Session: {}", httpSession.getId());

                Map<String, Object> oidcSession = (Map<String, Object>) httpSession.getAttribute(SESSION);
                if (oidcSession == null && create) {
                    oidcSession = new ConcurrentHashMap<>();
                    httpSession.setAttribute(SESSION, oidcSession);
                }

                return oidcSession;
            }
        }

        return null;
    }

    public <T> T getSessionAttribute(String name)
    {
        try {
            Map<String, Object> session = getOIDCSession(false);
            if (session != null) {
                return (T) session.get(name);
            }
        } catch (IllegalStateException e) {
            // expected if session is destroyed; e.g. after logout
            logger.debug("failed to get [{}] from session; already expired", name);
        }

        return null;
    }

    public <T> T removeSessionAttribute(String name)
    {
        Map<String, Object> session = getOIDCSession(false);
        if (session != null) {
            try {
                return (T) session.get(name);
            } finally {
                session.remove(name);
            }
        }

        return null;
    }

    public void setSessionAttribute(String name, Object value)
    {
        Map<String, Object> session = getOIDCSession(true);
        if (session != null) {
            if (value == null) {
                session.remove(name);
            } else {
                session.put(name, value);
            }
        }
    }

    /**
     * Starting or completing an authorization involves several modifications of the OIDC session, which must not be
     * mixed with the ones of another authorization started or completed at the same time in the same session (from
     * other browser tabs, for example).
     *
     * @return the lock to hold while starting or completing an authorization
     * @since 2.29.0
     */
    public Lock getSessionLock()
    {
        // The lock protects the HTTP session, which is shared by all the requests of the session
        Map<String, Object> session = getHTTPOIDCSession(true);
        if (session != null) {
            return (Lock) session.computeIfAbsent(PROP_SESSION_LOCK, k -> new ReentrantLock());
        }

        // No session to protect
        return new ReentrantLock();
    }

    /**
     * Remove from the OIDC session anything coming from a previous authorization, before starting a new one. The
     * authorizations still waiting for the provider answer are kept, so that the user can complete them.
     *
     * @since 2.29.0
     */
    public void resetOIDCSession()
    {
        Map<String, Object> session = getOIDCSession(true);
        if (session != null) {
            session.keySet().removeIf(key -> !SESSION_AUTHORIZATIONS_PROPERTIES.contains(key));
        }
    }

    /**
     * Remember the authorization currently described by the OIDC session, so that the callback can still find it when
     * other authorizations are started from the same session (from other browser tabs, for example) before the
     * provider answers.
     *
     * @param state the state sent to the provider for this authorization
     * @since 2.29.0
     */
    public void savePendingAuthorization(String state)
    {
        Map<String, Object> session = getOIDCSession(true);
        // The pending authorizations must be found by the callback request, so they are always stored in the HTTP
        // session, even when the authorization is described by an OIDC session stored in the execution context
        Map<String, Object> httpSession = getHTTPOIDCSession(true);
        if (session != null && httpSession != null) {
            Map<String, Object> authorization = new HashMap<>(session);
            authorization.keySet().removeAll(SESSION_AUTHORIZATIONS_PROPERTIES);

            Map<String, Map<String, Object>> authorizations = (Map<String, Map<String, Object>>) httpSession
                .computeIfAbsent(PROP_SESSION_PENDING_AUTHORIZATIONS, k -> new LinkedHashMap<>());
            synchronized (authorizations) {
                authorizations.put(state, authorization);

                // Don't let the session grow indefinitely with authorizations the user never completed
                Iterator<String> iterator = authorizations.keySet().iterator();
                while (authorizations.size() > MAX_PENDING_AUTHORIZATIONS) {
                    iterator.next();
                    iterator.remove();
                }
            }
        }
    }

    /**
     * @param state the state sent back by the provider
     * @return the authorization associated with the passed state, or {@code null} if none could be found
     * @since 2.29.0
     */
    public Map<String, Object> removePendingAuthorization(String state)
    {
        Map<String, Object> httpSession = getHTTPOIDCSession(false);
        Map<String, Map<String, Object>> authorizations = httpSession != null
            ? (Map<String, Map<String, Object>>) httpSession.get(PROP_SESSION_PENDING_AUTHORIZATIONS) : null;
        if (authorizations != null) {
            synchronized (authorizations) {
                return authorizations.remove(state);
            }
        }

        return null;
    }

    /**
     * Make the passed authorization the one described by the OIDC session, as it was when it was started.
     *
     * @param authorization the authorization to restore
     * @since 2.29.0
     */
    public void restorePendingAuthorization(Map<String, Object> authorization)
    {
        resetOIDCSession();

        Map<String, Object> session = getOIDCSession(true);
        if (session != null) {
            session.putAll(authorization);
        }
    }

    private String getRequestParameter(String key)
    {
        Request request = this.container.getRequest();
        if (request != null) {
            return (String) request.getProperty(key);
        }

        return null;
    }

    public Map<String, String> getMap(String key)
    {
        List<String> list = getProperty(key, List.class);

        Map<String, String> mapping;

        if (list != null && !list.isEmpty()) {
            mapping = new HashMap<>(list.size());

            for (String listItem : list) {
                int index = listItem.indexOf('=');

                if (index != -1) {
                    mapping.put(listItem.substring(0, index), listItem.substring(index + 1));
                }
            }
        } else {
            mapping = null;
        }

        return mapping;
    }

    @Override
    protected <T> T getProperty(String key, Class<T> valueClass)
    {
        return getProperty(key, valueClass, null);
    }

    @Override
    protected <T> T getProperty(String key, T def)
    {
        return getProperty(key, def != null ? (Class<T>) def.getClass() : null, def);
    }

    @Override
    protected <T> T getProperty(String key, Class<T> valueClass, T def)
    {
        this.logger.debug("Getting property [{}]", key);

        if (SAFE_PROPERTIES.contains(key)) {
            // Get property from request
            String requestValue = getRequestParameter(key);
            if (requestValue != null) {
                this.logger.debug("  -> request value: [{}]", requestValue);

                return valueClass != null ? this.converter.convert(valueClass, requestValue) : (T) requestValue;
            }
        }

        // Get property from session
        T sessionValue = getSessionAttribute(key);
        if (sessionValue != null) {
            this.logger.debug("  -> session value: [{}]", sessionValue);

            return sessionValue;
        }

        // Get the property from the wiki configuration
        org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration wikiClientConfiguration =
            getWikiClientConfiguration();
        if (wikiClientConfiguration != null) {
            T wikiValue = getWikiConfigurationAttribute(wikiClientConfiguration, key, valueClass);
            if (wikiValue != null) {
                this.logger.debug("  -> wiki client value: [{}]", wikiValue);

                return wikiValue;
            }
        }

        // Get property from configuration
        T value = valueClass != null ? this.configuration.getProperty(key, valueClass, def)
            : this.configuration.getProperty(key, def);

        this.logger.debug("  -> xwiki.properties value: [{}]", value);

        return value;
    }

    /**
     * @since 1.18
     */
    public String getSubjectFormater()
    {
        String userFormatter = getProperty(PROP_USER_SUBJECTFORMATER, String.class);
        if (userFormatter == null) {
            userFormatter = DEFAULT_USER_SUBJECTFORMATER;
        }

        return userFormatter;
    }

    private Pattern getForbiddenPattern(String prop)
    {
        return compilePropertyIntoPattern(prop, UserFormatterFactory.DEFAULT_FORBIDDEN_PATTERN);
    }

    private String getForbiddenReplacement(String prop)
    {
        String forbiddenReplacement = getProperty(prop, String.class);
        if (StringUtils.isEmpty(forbiddenReplacement)) {
            // The condition is only correct because DEFAULT_FORBIDDEN_REPLACEMENT is the empty String
            return UserFormatterFactory.DEFAULT_FORBIDDEN_REPLACEMENT;
        }

        return forbiddenReplacement;
    }

    /**
     * @since 2.23.0
     */
    public Pattern getSubjectForbiddenPattern()
    {
        return getForbiddenPattern(PROP_USER_SUBJECTFORBIDDENPATTERN);
    }

    /**
     * @since 2.23.0
     */
    public String getSubjectForbiddenReplacement()
    {
        return getForbiddenReplacement(PROP_USER_SUBJECTFORBIDDENREPLACEMENT);
    }

    /**
     * @since 1.11
     */
    public String getXWikiUserNameFormater()
    {
        String userFormatter = getProperty(PROP_USER_NAMEFORMATER, String.class);
        if (userFormatter == null) {
            userFormatter = DEFAULT_USER_NAMEFORMATER;
        }

        return userFormatter;
    }

    /**
     * @since 2.23.0
     */
    public Pattern getXWikiUserNameForbiddenPattern()
    {
        return getForbiddenPattern(PROP_USER_NAMEFORBIDDENPATTERN);
    }

    /**
     * @since 2.23.0
     */
    public String getXWikiUserNameForbiddenReplacement()
    {
        return getForbiddenReplacement(PROP_USER_NAMEFORBIDDENREPLACEMENT);
    }

    /**
     * @since 1.18
     */
    public Map<String, String> getUserMapping()
    {
        return getMap(PROP_USER_MAPPING);
    }

    public String getProvider()
    {
        String provider = getProperty(PROP_PROVIDER, String.class);

        if (StringUtils.isEmpty(provider)) {
            // Try the old property
            provider = getProperty(PROP_XWIKIPROVIDER, String.class);
        }

        // An empty provider is the same as no provider at all
        return StringUtils.isEmpty(provider) ? null : provider;
    }

    /**
     * @since 2.4.0
     */
    public Issuer getIssuer()
    {
        String provider = getProvider();

        return provider != null ? Issuer.parse(provider) : null;
    }

    private URI getEndPointFromProvider(Function<OIDCProviderMetadata, URI> providerSupplier)
        throws GeneralException, IOException, URISyntaxException
    {
        if (providerSupplier != null) {
            ClientProvider clientProvider = getClientProvider();
            if (clientProvider != null) {
                return providerSupplier.apply(clientProvider.getMetadata());
            }
        }

        return null;
    }

    private Endpoint getEndPoint(String hint, Function<OIDCProviderMetadata, URI> providerSupplier)
        throws URISyntaxException, GeneralException, IOException
    {
        // URI

        // TODO: use URI as Type when upgrading to a version of XWiki providing a URI converter
        String uriString = getProperty(PROPPREFIX_ENDPOINT + hint, String.class);

        URI uri;
        if (uriString == null) {
            // If no direct endpoint check if the configured provided indicates one
            uri = getEndPointFromProvider(providerSupplier);
            if (uri == null) {
                return null;
            }
        } else {
            uri = new URI(uriString);
        }

        // Headers

        Map<String, List<String>> headers = new LinkedHashMap<>();

        List<String> entries = getProperty(PROPPREFIX_ENDPOINT + hint + ".headers", List.class);
        if (entries != null) {
            for (String entry : entries) {
                int index = entry.indexOf(':');

                if (index > 0 && index < entry.length() - 1) {
                    headers.computeIfAbsent(entry.substring(0, index), key -> new ArrayList<>())
                        .add(entry.substring(index + 1));
                }
            }
        }

        return createEndpoint(uri, headers);
    }

    private Endpoint createEndpoint(URI uri, Map<String, List<String>> headers)
    {
        return new Endpoint(uri, headers, getHTTPConnectTimeout(), getHTTPReadTimeout());
    }

    /**
     * @return the maximum time to wait for the connection to a provider endpoint to be established, in milliseconds, 0
     *     for no limit
     * @since 2.29.0
     */
    public int getHTTPConnectTimeout()
    {
        return getProperty(PROP_HTTP_CONNECT_TIMEOUT, Endpoint.DEFAULT_CONNECT_TIMEOUT);
    }

    /**
     * @return the maximum time to wait for a provider endpoint to answer, in milliseconds, 0 for no limit
     * @since 2.29.0
     */
    public int getHTTPReadTimeout()
    {
        return getProperty(PROP_HTTP_READ_TIMEOUT, Endpoint.DEFAULT_READ_TIMEOUT);
    }

    /**
     * @since 2.26.0
     */
    public Endpoint getDiscoveryOIDCEndpoint() throws URISyntaxException, GeneralException, IOException
    {
        return getEndPoint("discovery", null);
    }

    public Endpoint getAuthorizationOIDCEndpoint() throws URISyntaxException, GeneralException, IOException
    {
        return getEndPoint(AuthorizationOIDCEndpoint.HINT, m -> m.getAuthorizationEndpointURI());
    }

    public Endpoint getTokenOIDCEndpoint() throws URISyntaxException, GeneralException, IOException
    {
        return getEndPoint(TokenOIDCEndpoint.HINT, m -> m.getTokenEndpointURI());
    }

    public Endpoint getUserInfoOIDCEndpoint() throws URISyntaxException, GeneralException, IOException
    {
        return getEndPoint(UserInfoOIDCEndpoint.HINT, m -> m.getUserInfoEndpointURI());
    }

    /**
     * @since 1.21
     */
    public Endpoint getLogoutOIDCEndpoint() throws URISyntaxException, GeneralException, IOException
    {
        return getEndPoint("logout", m -> m.getEndSessionEndpointURI());
    }

    public ClientID getClientID() throws GeneralException, IOException, URISyntaxException
    {
        // Try the configuration
        ClientID clientId = getConfiguredClientID();
        if (clientId != null) {
            return clientId;
        }

        // Ask the provider
        ClientProvider clientProvider = getClientProvider();
        if (clientProvider != null && clientProvider.getClientID() != null) {
            return clientProvider.getClientID();
        }

        // Fallback on instance id
        return new ClientID(this.instance.getInstanceId().getInstanceId());
    }

    public ClientID getConfiguredClientID()
    {
        String clientIdString = getProperty(PROP_CLIENTID, String.class);

        return clientIdString != null ? new ClientID(clientIdString) : null;
    }

    private Endpoint resolveDiscoveryEndpoint() throws GeneralException, IOException, URISyntaxException
    {
        // Check if the discovery endpoint is explicitly configured
        Endpoint discoveryEndpoint = getDiscoveryOIDCEndpoint();
        if (discoveryEndpoint != null) {
            return discoveryEndpoint;
        }

        // If not, try to resolve it from the issuer
        Issuer issuer = getIssuer();
        if (issuer != null) {
            return createEndpoint(OIDCProviderMetadata.resolveURL(issuer).toURI(), Map.of());
        }

        return null;
    }

    public ClientProvider getClientProvider() throws GeneralException, IOException, URISyntaxException
    {
        // Resolve the discovery endpoint URI
        Endpoint discoveryEndpoint = resolveDiscoveryEndpoint();
        if (discoveryEndpoint == null) {
            return null;
        }

        // Check the cache
        ClientProvider clientProvider = this.providers.getClientProvider(discoveryEndpoint.getURI());
        if (clientProvider != null) {
            return clientProvider;
        }

        // Get provider metadata
        OIDCProviderMetadata providerMetadata = loadOIDCProviderMetadata(discoveryEndpoint);

        // If not client id is explicitly provided, try to register the client
        ClientID clientID = getConfiguredClientID();
        if (clientID == null) {
            URI registrationEndpoint = providerMetadata.getRegistrationEndpointURI();
            if (registrationEndpoint != null) {
                OIDCClientRegistrationRequest request = new OIDCClientRegistrationRequest(registrationEndpoint,
                    createClientMetadata(), getRegisterEndpointToken());

                HTTPRequest httpRequest = createEndpoint(registrationEndpoint, null).prepare(request.toHTTPRequest());
                HTTPResponse httpResponse = httpRequest.send();

                if (!httpResponse.indicatesSuccess()) {
                    throw new GeneralException(
                        String.format("Failed to register the client on [%s]: %s", registrationEndpoint,
                            OIDCErrors.describe(httpResponse)));
                }

                OIDCClientInformationResponse response = OIDCClientInformationResponse.parse(httpResponse);

                clientID = response.getOIDCClientInformation().getID();
            }
        }

        return this.providers.setClientProvider(discoveryEndpoint.getURI(), providerMetadata, clientID);
    }

    private OIDCProviderMetadata loadOIDCProviderMetadata(Endpoint discoveryEndpoint)
        throws GeneralException, IOException
    {
        HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.GET, discoveryEndpoint.getURI());
        discoveryEndpoint.prepare(httpRequest);

        HTTPResponse httpResponse = httpRequest.send();

        if (httpResponse.getStatusCode() != 200) {
            throw new IOException("Couldn't download OpenID Provider metadata from " + discoveryEndpoint.getURI()
                + ": Status code " + httpResponse.getStatusCode());
        }

        JSONObject jsonObject = httpResponse.getBodyAsJSONObject();

        OIDCProviderMetadata providerMetadata = OIDCProviderMetadata.parse(jsonObject);

        // Make sure the returned issuer matches the expected one, if any.
        Issuer issuer = getIssuer();
        if (issuer != null && !issuer.equalsIgnoreTrailingSlash(providerMetadata.getIssuer())) {
            throw new GeneralException(String.format("The returned issuer [%s] doesn't match the expected [%s]",
                providerMetadata.getIssuer(), issuer));
        }

        return providerMetadata;
    }

    public OIDCClientMetadata createClientMetadata() throws MalformedURLException, URISyntaxException
    {
        OIDCClientMetadata metadata = new OIDCClientMetadata();

        metadata.setApplicationType(ApplicationType.WEB);
        metadata.setBackChannelLogoutURI(this.manager.createEndPointURI(BackChannelLogoutOIDCEndpoint.HINT));
        metadata.setRedirectionURI(this.manager.createEndPointURI(CallbackOIDCEndpoint.HINT));

        return metadata;
    }

    private OIDCClientInformation createClientInformation() throws URISyntaxException, GeneralException, IOException
    {
        return new OIDCClientInformation(getClientID(), createClientMetadata());
    }

    /**
     * @since 2.18.1
     */
    public OIDCClientInformation createClientInformation(JWT jwt)
        throws URISyntaxException, GeneralException, IOException
    {
        Objects.requireNonNull(jwt, "The token must not be null");

        OIDCClientInformation clientInformation = createClientInformation();

        // Expect whatever the token actually sends
        if (jwt instanceof SignedJWT) {
            setJWSAlg(clientInformation.getOIDCMetadata(), ((SignedJWT) jwt).getHeader().getAlgorithm());
        } else if (jwt instanceof EncryptedJWT) {
            setJWEAlg(clientInformation.getOIDCMetadata(), ((EncryptedJWT) jwt).getHeader().getAlgorithm(),
                ((EncryptedJWT) jwt).getHeader().getEncryptionMethod());

            // It's mandatory to set a JWS algorithm, even if it's "none", otherwise the Nimbus library will throw an
            // exception when trying to parse the ID Token.
            // Use RS256 as default, since it's the most common algorithm used for signing ID Tokens.
            // TODO: add proper support of registering and configure this instead of hoping that the provider will use
            // RS256 for signing ID Tokens.
            setJWSAlg(clientInformation.getOIDCMetadata(), JWSAlgorithm.RS256);
        }

        return clientInformation;
    }

    private void setJWSAlg(OIDCClientMetadata metadata, JWSAlgorithm alg)
    {
        metadata.setIDTokenJWSAlg(alg);
        metadata.setUserInfoJWSAlg(alg);
    }

    private void setJWEAlg(OIDCClientMetadata metadata, JWEAlgorithm alg, EncryptionMethod enc)
    {
        metadata.setIDTokenJWEAlg(alg);
        metadata.setIDTokenJWEEnc(enc);
        metadata.setUserInfoJWEAlg(alg);
        metadata.setUserInfoJWEEnc(enc);
    }

    /**
     * @since 1.13
     */
    public Secret getSecret()
    {
        String secret = getProperty(PROP_SECRET, String.class);
        if (StringUtils.isBlank(secret)) {
            return null;
        } else {
            return new Secret(secret);
        }
    }

    /**
     * @since 1.13
     */
    public ClientAuthenticationMethod getTokenEndPointAuthMethod()
    {
        return toClientAuthenticationMethod(getProperty(PROP_ENDPOINT_TOKEN_AUTH_METHOD, String.class));
    }

    /**
     * Gets the authentication of XWiki as a client of the provider, to use when XWiki itself calls a provider endpoint.
     *
     * @return the client authentication based on the configured secret and on the token endpoint authentication method
     *     ({@code client_secret_basic} by default), or {@code null} when no secret is configured
     * @throws GeneralException when failing to get the client ID from the provider
     * @throws IOException when failing to get the client ID from the provider
     * @throws URISyntaxException when failing to get the client ID from the provider
     * @since 2.31.0
     */
    public ClientAuthentication getClientAuthentication() throws GeneralException, IOException, URISyntaxException
    {
        return OIDCTokenRequestHelper.getClientAuthentication(getTokenEndPointAuthMethod(), getClientID(),
            getSecret());
    }

    /**
     * @param authMethod the authentication method to parse
     * @return the corresponding clieent authentication method
     * @since 2.16.0
     */
    public ClientAuthenticationMethod toClientAuthenticationMethod(String authMethod)
    {
        if ("client_secret_post".equalsIgnoreCase(authMethod)) {
            return ClientAuthenticationMethod.CLIENT_SECRET_POST;
        } else {
            return ClientAuthenticationMethod.CLIENT_SECRET_BASIC;
        }
    }

    /**
     * @since 1.13
     */
    public HTTPRequest.Method getUserInfoEndPointMethod()
    {
        return getProperty(PROP_ENDPOINT_USERINFO_METHOD, HTTPRequest.Method.GET);
    }

    /**
     * @return the way to send the RP-initiated logout request to the provider
     * @since 2.31.0
     */
    public LogoutMethod getLogoutEndPointMethod()
    {
        return getProperty(PROP_ENDPOINT_LOGOUT_METHOD, LogoutMethod.GET);
    }

    public String getSessionState()
    {
        return getSessionAttribute(PROP_STATE);
    }

    /**
     * @return true if the current authorization was started without any interaction with the user
     * @since 2.33.0
     */
    public boolean isSessionSilent()
    {
        return Boolean.TRUE.equals(getSessionAttribute(PROP_SESSION_SILENT));
    }

    /**
     * @param silent true if the current authorization is started without any interaction with the user
     * @since 2.33.0
     */
    public void setSessionSilent(boolean silent)
    {
        setSessionAttribute(PROP_SESSION_SILENT, silent ? Boolean.TRUE : null);
    }

    /**
     * PKCE support
     *
     * @since 2.20.0
     */
    public CodeVerifier getSessionCodeVerifier()
    {
        String secret = getSessionAttribute(PROP_SESSION_CODE_VERIFIER);
        return secret != null ? new CodeVerifier(secret) : null;
    }

    /**
     * @since 2.20.0
     */
    public void setSessionCodeVerifier(CodeVerifier codeVerifier)
    {
        setSessionAttribute(PROP_SESSION_CODE_VERIFIER, codeVerifier.getValue());
    }

    public void setSessionState(String state)
    {
        setSessionAttribute(PROP_STATE, state);
    }

    public String removeSessionState()
    {
        return removeSessionAttribute(PROP_STATE);
    }

    /**
     * @since 2.8.7
     */
    public Nonce getSessionNonce()
    {
        String nonceString = getSessionAttribute(PROP_NONCE);

        return nonceString != null ? new Nonce(nonceString) : null;
    }

    /**
     * @since 2.8.7
     */
    public void setSessionNonce(String nonce)
    {
        setSessionAttribute(PROP_NONCE, nonce);
    }

    /**
     * @since 2.8.7
     */
    public Nonce removeSessionNonce()
    {
        String nonceString = removeSessionAttribute(PROP_NONCE);

        return nonceString != null ? new Nonce(nonceString) : null;
    }

    public boolean isSkipped()
    {
        if (isTryLocalEnabled()) {
            return getProperty(PROP_SKIPPED, false);
        }

        return false;
    }

    /**
     * Indicates whether the user is asked which provider to use when neither the provider nor the authorization
     * endpoint is configured.
     *
     * @return {@code true} if the user is asked for the provider, {@code false} (the default) to skip the OpenID
     *         Connect authentication instead
     * @since 2.32.0
     */
    public boolean isAskProviderEnabled()
    {
        return getProperty(PROP_ASKPROVIDER, false);
    }

    public boolean isTryLocalEnabled()
    {
        return getProperty(PROP_TRYLOCAL, true);
    }

    /**
     * @return true if the authentication of a user coming back after the HTTP session expired should be silently
     *     restarted
     * @since 2.33.0
     */
    public boolean isSilentReauthenticationEnabled()
    {
        return getProperty(PROP_SILENT_REAUTHENTICATION, true);
    }

    /**
     * @return how long after the last authentication a silent re-authentication is still attempted, in seconds
     * @since 2.33.0
     */
    public int getSilentReauthenticationCookieMaxAge()
    {
        // 30 days
        return getProperty(PROP_SILENT_REAUTHENTICATION_COOKIE_MAXAGE, 2592000);
    }

    /**
     * @since 1.2
     */
    public OIDCClaimsRequest getClaimsRequest()
    {
        // Parse the complete claims JSON if configured
        String claimsJson = getProperty(PROP_CLAIMS, String.class);
        OIDCClaimsRequest claimsRequest = null;
        if (claimsJson != null && claimsJson.trim().length() > 0) {
            try {
                claimsRequest = OIDCClaimsRequest.parse(claimsJson);
            } catch (ParseException e) {
                this.logger.warn("Parsing claims JSON [{}] failed with message: {}", claimsJson,
                    ExceptionUtils.getRootCauseMessage(e));
            }
        }

        // Use idtokenclaims + userinfoclaims if json was not specified or if there was a parser error
        if (claimsRequest == null) {
            claimsRequest = new OIDCClaimsRequest();

            // ID Token claims
            List<String> idtokenclaims = getIDTokenClaims();
            if (idtokenclaims != null && !idtokenclaims.isEmpty()) {
                ClaimsSetRequest idtokenclaimsRequest = new ClaimsSetRequest();

                for (String claim : idtokenclaims) {
                    idtokenclaimsRequest = idtokenclaimsRequest.add(claim);
                }

                claimsRequest = claimsRequest.withIDTokenClaimsRequest(idtokenclaimsRequest);
            }

            // UserInfo claims
            List<String> userinfoclaims = getUserInfoClaims();
            if (userinfoclaims != null && !userinfoclaims.isEmpty()) {
                ClaimsSetRequest userinfoclaimsRequest = new ClaimsSetRequest();

                for (String claim : userinfoclaims) {
                    userinfoclaimsRequest = userinfoclaimsRequest.add(claim);
                }

                claimsRequest = claimsRequest.withUserInfoClaimsRequest(userinfoclaimsRequest);
            }
        }

        return claimsRequest;
    }

    private List<String> getListProperty(String key)
    {
        return getListProperty(key, null);
    }

    private List<String> getListProperty(String key, List<String> def)
    {
        // Explicitly convert to List since the default value is usually of a private type (created with Arrays#asList,
        // for example) which cannot be converted to
        List<String> claims = getProperty(key, List.class, def);

        if (claims != null && claims.size() == 1 && claims.get(0).equals("")) {
            claims = Collections.emptyList();
        }

        return claims;
    }

    /**
     * @since 1.2
     */
    public List<String> getIDTokenClaims()
    {
        return getListProperty(PROP_IDTOKENCLAIMS, DEFAULT_IDTOKENCLAIMS);
    }

    /**
     * @since 1.2
     */
    public List<String> getUserInfoClaims()
    {
        return getListProperty(PROP_USERINFOCLAIMS, DEFAULT_USERINFOCLAIMS);
    }

    /**
     * @since 1.12
     */
    public int getUserInfoRefreshRate()
    {
        return getProperty(PROP_USERINFOREFRESHRATE, 600000);
    }

    /**
     * @since 2.9.0
     */
    public boolean isUserInfoSkipped()
    {
        return getProperty(PROP_USERINFO_SKIP, false);
    }

    /**
     * @return true if users should be authenticated from a token set in an HTTP header of the request
     * @since 2.32.0
     */
    public boolean isExternalTokenEnabled()
    {
        Boolean enabled = getExternalTokenProperty(PROP_EXTERNALTOKEN_ENABLED, Boolean.class);

        return enabled != null && enabled;
    }

    /**
     * @return the configured name of the HTTP header containing the token, or {@code null} if none is configured, in
     *     which case the token is expected in the standard {@code Authorization: Bearer <token>} header
     * @since 2.32.0
     */
    public String getExternalTokenHeader()
    {
        return StringUtils.trimToNull(getExternalTokenProperty(PROP_EXTERNALTOKEN_HEADER, String.class));
    }

    /**
     * @return the URI of the JSON Web Key Set containing the public keys used to verify the signature of the token
     * @since 2.32.0
     */
    public String getExternalTokenJWKSURI()
    {
        return StringUtils.trimToNull(getExternalTokenProperty(PROP_EXTERNALTOKEN_JWKSURI, String.class));
    }

    /**
     * @return the expected issuer of the token, {@code null} when not configured (no token is accepted then)
     * @since 2.32.0
     */
    public String getExternalTokenIssuer()
    {
        return StringUtils.trimToNull(getExternalTokenProperty(PROP_EXTERNALTOKEN_ISSUER, String.class));
    }

    /**
     * @return the accepted audiences of the token, empty when not configured (no token is accepted then)
     * @since 2.32.0
     */
    public List<String> getExternalTokenAudience()
    {
        return getExternalTokenList(PROP_EXTERNALTOKEN_AUDIENCE);
    }

    /**
     * @return the accepted algorithms of the token signature, empty to accept the default ones
     * @since 2.32.0
     */
    public List<String> getExternalTokenAlgorithms()
    {
        return getExternalTokenList(PROP_EXTERNALTOKEN_ALGORITHMS);
    }

    private List<String> getExternalTokenList(String key)
    {
        // Don't pass a default value class: an empty list implementation class cannot be converted to
        List<String> values = getExternalTokenProperty(key, List.class);

        if (values == null || (values.size() == 1 && values.get(0).equals(""))) {
            return Collections.emptyList();
        }

        return values;
    }

    /**
     * Get a setting of the authentication from an external token. Unlike the other settings, it's configured for
     * the whole farm: it's never taken from the request, the session or a client configuration (which the user can
     * select through the client configuration cookie), only from the OIDC clients configuration of the main wiki, or
     * else from xwiki.properties. The sender of the token must not be able to choose how it's validated, and a subwiki
     * administrator must not be able to change how the global users are authenticated.
     */
    private <T> T getExternalTokenProperty(String key, Class<T> valueClass)
    {
        Object wikiValue = getWikiExternalTokenProperty(key);
        if (wikiValue != null) {
            return valueClass.cast(wikiValue);
        }

        return this.configuration.getProperty(key, valueClass);
    }

    private Object getWikiExternalTokenProperty(String key)
    {
        switch (key) {
            case PROP_EXTERNALTOKEN_ENABLED:
                return this.clientsConfigurationStore.getExternalTokenEnabled();
            case PROP_EXTERNALTOKEN_HEADER:
                return this.clientsConfigurationStore.getExternalTokenHeader();
            case PROP_EXTERNALTOKEN_JWKSURI:
                return this.clientsConfigurationStore.getExternalTokenJWKSURI();
            case PROP_EXTERNALTOKEN_ISSUER:
                return this.clientsConfigurationStore.getExternalTokenIssuer();
            case PROP_EXTERNALTOKEN_AUDIENCE:
                return this.clientsConfigurationStore.getExternalTokenAudience();
            case PROP_EXTERNALTOKEN_ALGORITHMS:
                return this.clientsConfigurationStore.getExternalTokenAlgorithms();
            case PROP_EXTERNALTOKEN_USERISSUER:
                return this.clientsConfigurationStore.getExternalTokenUserIssuer();
            default:
                return null;
        }
    }

    /**
     * @return the issuer to associate with the users authenticated from the token, {@code null} to use the issuer of
     *     the token
     * @since 2.32.0
     */
    public String getExternalTokenUserIssuer()
    {
        return StringUtils.trimToNull(getExternalTokenProperty(PROP_EXTERNALTOKEN_USERISSUER, String.class));
    }

    /**
     * @since 1.2
     */
    public Scope getScope()
    {
        List<String> scopeValues = getProperty(PROP_SCOPE, List.class);

        if (CollectionUtils.isEmpty(scopeValues)) {
            return new Scope(OIDCScopeValue.OPENID, OIDCScopeValue.PROFILE, OIDCScopeValue.EMAIL,
                OIDCScopeValue.ADDRESS, OIDCScopeValue.PHONE);
        }

        return new Scope(scopeValues.toArray(new String[0]));
    }

    /**
     * @return the OIDC response type to use
     * @since 2.7.0
     */
    public ResponseType getResponseType()
    {
        List<String> responseTypeValues = getProperty(PROP_RESPONSE_TYPE, List.class);

        if (CollectionUtils.isEmpty(responseTypeValues)) {
            return ResponseType.CODE;
        }

        return new ResponseType(responseTypeValues.toArray(new String[0]));
    }

    /**
     * @since 1.10
     */
    public GroupMapping getGroupMapping()
    {
        List<String> groupsMapping = getProperty(PROP_GROUPS_MAPPING, List.class);

        GroupMapping groups;

        if (groupsMapping != null && !groupsMapping.isEmpty()) {
            groups = new GroupMapping(groupsMapping.size());

            for (String groupMapping : groupsMapping) {
                int index = groupMapping.indexOf('=');

                if (index != -1) {
                    String xwikiGroup = toXWikiGroup(groupMapping.substring(0, index));
                    String providerGroup = groupMapping.substring(index + 1);

                    // Add to XWiki mapping
                    Set<String> providerGroups = groups.xwikiMapping.computeIfAbsent(xwikiGroup, k -> new HashSet<>());
                    providerGroups.add(providerGroup);

                    // Add to provider mapping
                    Set<String> xwikiGroups =
                        groups.providerMapping.computeIfAbsent(providerGroup, k -> new HashSet<>());
                    xwikiGroups.add(xwikiGroup);
                }
            }
        } else {
            groups = null;
        }

        return groups;
    }

    /**
     * @since 2.19.0
     */
    public Pattern getGroupMappingIncludePattern()
    {
        return compilePropertyIntoPattern(PROP_GROUPS_MAPPING_INCLUDE, null);
    }

    /**
     * @since 2.19.0
     */
    public Pattern getGroupMappingExcludePattern()
    {
        return compilePropertyIntoPattern(PROP_GROUPS_MAPPING_EXCLUDE, null);
    }

    private Pattern compilePropertyIntoPattern(String propertyName, Pattern def)
    {
        String regex = getProperty(propertyName, String.class);

        if (StringUtils.isEmpty(regex)) {
            return def;
        }
        try {
            // TODO: don't compile each time (but allow changes coming from the wiki configuration)
            return Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            logger.warn("Exception while compiling regex {} configured for {}, skipping configuration", regex,
                propertyName, e);
            return def;
        }
    }

    /**
     * @since 1.10
     */
    public String toXWikiGroup(String group)
    {
        return group.startsWith(XWIKI_GROUP_PREFIX) ? group
            : this.entityReferenceResolver.serialize(new LocalDocumentReference(XWIKI_SPACE, group));
    }

    /**
     * @since 1.10
     */
    public List<String> getAllowedGroups()
    {
        List<String> groups = getListProperty(PROP_GROUPS_ALLOWED);

        return groups != null && !groups.isEmpty() ? groups : null;
    }

    private boolean isAllGroupImplicit()
    {
        return "1".equals(this.xwikicfg.getProperty("xwiki.authentication.group.allgroupimplicit"));
    }

    /**
     * @since 2.4.0
     */
    public Set<String> getInitialXWikiGroups()
    {
        if (this.mandatoryXWikiGroups == null) {
            String groupsPreference = isAllGroupImplicit() ? this.xwikicfg.getProperty("xwiki.users.initialGroups")
                : this.xwikicfg.getProperty("xwiki.users.initialGroups", "XWiki.XWikiAllGroup");

            if (groupsPreference != null) {
                String[] groups = groupsPreference.split(",");

                this.mandatoryXWikiGroups = new HashSet<>(Arrays.asList(groups));
            } else {
                this.mandatoryXWikiGroups = Collections.emptySet();
            }
        }

        return this.mandatoryXWikiGroups;
    }

    /**
     * @since 1.10
     */
    public List<String> getForbiddenGroups()
    {
        List<String> groups = getListProperty(PROP_GROUPS_FORBIDDEN);

        return groups != null && !groups.isEmpty() ? groups : null;
    }

    /**
     * @since 1.27
     */
    public String getGroupPrefix()
    {
        String groupPrefix = getProperty(PROP_GROUPS_PREFIX, String.class);
        return groupPrefix != null && !groupPrefix.isEmpty() ? groupPrefix : null;
    }

    /**
     * @since 1.27
     */
    public String getGroupSeparator()
    {
        return getProperty(PROP_GROUPS_SEPARATOR, String.class);
    }

    /**
     * @return the right to give to the user on its own profile
     * @since 1.36.0
     */
    public String getUserOwnProfileRights()
    {
        return getProperty(PROP_USER_OWNPROFILERIGHTS, DEFAULT_USER_OWNPROFILERIGHTS);
    }

    /**
     * @return the token to use to access the register API
     * @since 2.4.0
     */
    public BearerAccessToken getRegisterEndpointToken()
    {
        String property = getProperty(PROP_ENDPOINT_RESGISTER_TOKEN, String.class);

        if (property == null) {
            return null;
        }

        return new BearerAccessToken(property);
    }

    // Session only

    /**
     * @since 1.2
     */
    public Date removeUserInfoExpirationDate()
    {
        return removeSessionAttribute(PROP_SESSION_USERINFO_EXPORATIONDATE);
    }

    /**
     * @since 1.2
     */
    public void setUserInfoExpirationDate(Date date)
    {
        setSessionAttribute(PROP_SESSION_USERINFO_EXPORATIONDATE, date);
    }

    /**
     * @since 1.2
     */
    public void resetUserInfoExpirationDate()
    {
        LocalDateTime expiration = LocalDateTime.now().plusMillis(getUserInfoRefreshRate());

        setUserInfoExpirationDate(expiration.toDate());
    }

    /**
     * @param defaultLogoutURL the URL to use if none is set in the configuration.
     * @return the URL to redirect to after logout.
     * @since 2.32.2
     */
    public String getLogoutRedirectURL(String defaultLogoutURL)
    {
        return getProperty(PROP_LOGOUT_REDIRECT_URL, defaultLogoutURL);
    }

    /**
     * @return {@code true} if the ID Token should be skipped at logout, or {@code false} otherwise.
     * @since 2.18.0
     */
    public boolean skipIdTokenFromLogout()
    {
        return getProperty(PROP_SKIP_LOGOUT_ID_TOKEN, false);
    }

    /**
     * @since 1.2
     */
    public AccessToken getAccessToken()
    {
        String accessTokenValue = getSessionAttribute(PROP_SESSION_ACCESSTOKEN);

        return accessTokenValue != null ? new BearerAccessToken(accessTokenValue) : null;
    }

    /**
     * @since 2.22.0
     */
    public RefreshToken getRefreshToken()
    {
        String refreshTokenValue = getSessionAttribute(PROP_SESSION_REFRESHTOKEN);

        return refreshTokenValue != null ? new RefreshToken(refreshTokenValue) : null;
    }

    /**
     * @since 1.2
     */
    public void setAccessToken(AccessToken accessToken, RefreshToken refreshToken)
    {
        if (isAuthenticationConfiguration()) {
            // Don't store the BearerAccessToken object directly as it could cause classloader problems when an
            // extension is
            // upgraded
            setSessionAttribute(PROP_SESSION_ACCESSTOKEN, accessToken.getValue());
            setSessionAttribute(PROP_SESSION_REFRESHTOKEN, refreshToken == null ? null : refreshToken.getValue());

            long lifetime = accessToken.getLifetime();
            if (lifetime == 0) {
                setSessionAttribute(PROP_SESSION_ACCESSTOKEN_EXPIRATION_TIMESTAMP, 0L);
            } else {
                long expirationTimestamp = System.currentTimeMillis() + (lifetime * 1000);
                setSessionAttribute(PROP_SESSION_ACCESSTOKEN_EXPIRATION_TIMESTAMP, expirationTimestamp);
            }
        }
    }

    /**
     * @since 2.22.0
     */
    public boolean isAccessTokenExpired()
    {
        Long expirationTimestamp = getSessionAttribute(PROP_SESSION_ACCESSTOKEN_EXPIRATION_TIMESTAMP);
        if (expirationTimestamp == null || expirationTimestamp == 0) {
            // we don't have expiration data
            return false;
        }

        return expirationTimestamp <= System.currentTimeMillis();
    }

    /**
     * @param accessToken the access token to store
     * @param refreshToken the refresh token to store
     * @since 2.15.0
     */
    public void storeTokens(AccessToken accessToken, RefreshToken refreshToken)
    {
        org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration wikiConfiguration = getWikiClientConfiguration();

        if (wikiConfiguration != null
            && !org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration.TokenStorageScope.NONE
            .equals(wikiConfiguration.getTokenStorageScope()))
        {
            try {
                XWikiContext context = contextProvider.get();
                XWikiUser user = context.getWiki().checkAuth(context);
                context.setUserReference(user.getUserReference());

                NimbusOAuth2Token token = new NimbusOAuth2Token(wikiConfiguration,
                    tokenStore.getConfiguredObjectReference(wikiConfiguration), accessToken, refreshToken);
                tokenStore.saveToken(token);
            } catch (OAuth2Exception | XWikiException e) {
                logger.error("Failed to save the access token for configuration [{}]", wikiConfiguration, e);
            }
        }
    }

    /**
     * @since 1.2
     */
    public IDTokenClaimsSet getIdToken()
    {
        String value = getSessionAttribute(PROP_SESSION_IDTOKEN);

        try {
            return value != null ? IDTokenClaimsSet.parse(value) : null;
        } catch (ParseException e) {
            // Should never happen since the value was serialized from a IDTokenClaimsSet
            this.logger.error("Failed to parse the id token from the session with value [{}]", value, e);

            // Return null in that case
            return null;
        }
    }

    /**
     * @since 1.2
     */
    public void setIdToken(IDTokenClaimsSet idToken)
    {
        // We don't store the IDTokenClaimsSet object directly as it could cause classloader problem when an extension
        // is upgraded
        setSessionAttribute(PROP_SESSION_IDTOKEN, idToken.toJSONString());
    }

    /**
     * @since 2.12.0
     */
    public JWT getIdTokenJWT()
    {
        String value = getSessionAttribute(PROP_SESSION_IDTOKEN_JWT);

        try {
            return value != null ? JWTParser.parse(value) : null;
        } catch (java.text.ParseException e) {
            // Should never happen since the value was serialized from a IDTokenClaimsSet
            this.logger.error("Failed to parse the id token JWT from the session", e);

            // Return null in that case
            return null;
        }
    }

    /**
     * @since 2.12.0
     */
    public void setIdTokenJWT(JWT idToken)
    {
        // We don't store the JWT object directly as it could cause classloader problem when an extension is upgraded
        setSessionAttribute(PROP_SESSION_IDTOKEN_JWT, idToken.serialize());
    }

    /**
     * @since 1.2
     */
    public URI getSuccessRedirectURI()
    {
        URI uri = getSessionAttribute(PROP_INITIAL_REQUEST);
        if (uri == null) {
            // TODO: return wiki hope page
        }

        return uri;
    }

    /**
     * @since 1.2
     */
    public void setSuccessRedirectURI(URI uri)
    {
        setSessionAttribute(PROP_INITIAL_REQUEST, uri);
    }

    /**
     * @return true if groups should be synchronized (in which case if the provider does not answer to the group claim
     *     it means the user does not belong to any group)
     * @since 1.14
     */
    public boolean isGroupSync()
    {
        this.logger.debug("I group sync disabled ?");

        String groupClaim = getGroupClaim();

        // Trying the userinfo claims (it should be the most common way to request the user's membership)
        if (getUserInfoClaims().contains(groupClaim)) {
            return true;
        }

        this.logger.debug("    - Group claim [{}] not found in userinfo claims ({})", groupClaim, getUserInfoClaims());

        // Trying the idtoken claims
        if (getIDTokenClaims().contains(groupClaim)) {
            return true;
        }

        this.logger.debug("    - Group claim [{}] not found in id token claims ({})", groupClaim, getIDTokenClaims());

        // Checking if the group claim name is custom
        if (!DEFAULT_GROUPSCLAIM.equals(groupClaim)) {
            return true;
        }

        this.logger.debug("    - Group claim [{}] is the default one", groupClaim);

        // Checking if the group mapping has been configured
        if (getGroupMapping() != null) {
            return true;
        }

        this.logger.debug("    - No group mapping configured");

        return false;
    }

    /**
     * @return true if the user profile should be enabled on first login
     * @since 2.5.0
     */
    public boolean getEnableUser()
    {
        return getProperty(PROP_ENABLE_USER, true);
    }

    /**
     * @return true if a user account should be created automatically when authenticating via OIDC for the first time
     * @since 2.30.0
     */
    public boolean isCreateUser()
    {
        return getProperty(PROP_CREATE_USER, true);
    }

    /**
     * @return true if the current configuration is to be used for authentication
     */
    public boolean isAuthenticationConfiguration()
    {
        Boolean sessionAttribute = getSessionAttribute(PROP_IS_USED_FOR_AUTHENTICATION);
        if (getSessionAttribute(PROP_IS_USED_FOR_AUTHENTICATION) != null) {
            return sessionAttribute;
        } else {
            // In case no attribute is defined, the default is to consider that we are authenticating.
            return true;
        }
    }

    /**
     * @return the OIDC provider specified by the client for the authentication.
     */
    private String getOIDCProviderName()
    {
        // Check if the session has a key indicating which configuration to use
        // We rely on the fact that the OIDC session is cleared before any authentication or authorization attempt
        String sessionProviderName = getSessionAttribute(DEFAULT_CLIENT_CONFIGURATION_PROPERTY);
        if (sessionProviderName != null) {
            return sessionProviderName;
        }

        // The wiki configuration takes precedence over xwiki.properties
        String cookieName = this.clientsConfigurationStore.getClientConfigurationCookie();
        if (cookieName == null) {
            cookieName =
                this.configuration.getProperty(CLIENT_CONFIGURATION_COOKIE_PROPERTY, DEFAULT_OIDC_CONFIGURATION_COOKIE);
        }

        String fallbackProviderName = getDefaultOIDCProviderName();

        // Check if a cookie exists, indicating which configuration to use
        XWikiContext context = contextProvider.get();
        if (context.getRequest() instanceof XWikiServletRequest) {
            XWikiServletRequest request = (XWikiServletRequest) context.getRequest();

            Cookie cookie = request.getCookie(cookieName);
            if (cookie != null) {
                // We need to save the chosen provider in the session, so that it's easier to get it when we don't
                // have access to the request.
                setSessionAttribute(DEFAULT_CLIENT_CONFIGURATION_PROPERTY, cookie.getValue());

                return cookie.getValue();
            }
        }

        return fallbackProviderName;
    }

    /**
     * @return the name of the default client configuration of the wiki, whatever the one selected by the user
     */
    String getDefaultOIDCProviderName()
    {
        // The wiki configuration takes precedence over xwiki.properties
        String providerName = this.clientsConfigurationStore.getDefaultClientConfiguration();
        if (providerName == null) {
            providerName =
                this.configuration.getProperty(DEFAULT_CLIENT_CONFIGURATION_PROPERTY, DEFAULT_CLIENT_CONFIGURATION);
        }

        return providerName;
    }

    private org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration getWikiClientConfiguration()
    {
        return getWikiClientConfiguration(getOIDCProviderName());
    }

    private org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration getWikiClientConfiguration(String configName)
    {
        this.logger.debug("    Wiki configuration name is [{}]", configName);

        try {
            return oidcClientConfigurationStore.getOIDCClientConfiguration(configName);
        } catch (XWikiException | QueryException e) {
            this.logger.error("Failed to load the wiki OIDC client configuration with name [{}]", configName, e);
        }

        return null;
    }

    /**
     * Bridge to allow the conversion to the wiki client configuration.
     *
     * @param clientConfiguration the client configuration to use
     * @param key the key to look for
     * @param returnType the return type
     * @return the configuration. Null if the configuration key is invalid
     */
    private <T> T getWikiConfigurationAttribute(
        org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration clientConfiguration, String key, Type returnType)
    {
        Object returnValue = null;
        switch (key) {
            case PROP_GROUPS_CLAIM:
                returnValue = clientConfiguration.getGroupClaim();
                break;
            case PROP_GROUPS_MAPPING:
                returnValue = clientConfiguration.getGroupMapping();
                break;
            case PROP_GROUPS_MAPPING_INCLUDE:
                returnValue = clientConfiguration.getGroupMappingInclude();
                break;
            case PROP_GROUPS_MAPPING_EXCLUDE:
                returnValue = clientConfiguration.getGroupMappingExclude();
                break;
            case PROP_GROUPS_ALLOWED:
                returnValue = clientConfiguration.getAllowedGroups();
                break;
            case PROP_GROUPS_FORBIDDEN:
                returnValue = clientConfiguration.getForbiddenGroups();
                break;
            case PROP_USER_SUBJECTFORMATER:
                returnValue = clientConfiguration.getUserSubjectFormatter();
                break;
            case PROP_USER_SUBJECTFORBIDDENPATTERN:
                returnValue = clientConfiguration.getUserSubjectForbiddenPattern();
                break;
            case PROP_USER_SUBJECTFORBIDDENREPLACEMENT:
                returnValue = clientConfiguration.getUserSubjectForbiddenReplacement();
                break;
            case PROP_USER_NAMEFORMATER:
                returnValue = clientConfiguration.getUserNameFormatter();
                break;
            case PROP_USER_NAMEFORBIDDENPATTERN:
                returnValue = clientConfiguration.getUserNameForbiddenPattern();
                break;
            case PROP_USER_NAMEFORBIDDENREPLACEMENT:
                returnValue = clientConfiguration.getUserNameForbiddenReplacement();
                break;
            case PROP_USER_MAPPING:
                returnValue = clientConfiguration.getUserMapping();
                break;
            case PROP_PROVIDER:
                returnValue = clientConfiguration.getProvider();
                break;
            case PROP_XWIKIPROVIDER:
                returnValue = clientConfiguration.getXWikiProvider();
                break;
            case PROP_ENDPOINT_DISCOVERY:
                returnValue = clientConfiguration.getDiscoveryEndpoint();
                break;
            case PROP_ENDPOINT_AUTHORIZATION:
                returnValue = clientConfiguration.getAuthorizationEndpoint();
                break;
            case PROP_ENDPOINT_TOKEN:
                returnValue = clientConfiguration.getTokenEndpoint();
                break;
            case PROP_ENDPOINT_USERINFO:
                returnValue = clientConfiguration.getUserInfoEndpoint();
                break;
            case PROP_ENDPOINT_LOGOUT:
                returnValue = clientConfiguration.getLogoutEndpoint();
                break;
            case PROP_CLIENTID:
                returnValue = clientConfiguration.getClientId();
                break;
            case PROP_SECRET:
                returnValue = clientConfiguration.getClientSecret();
                break;
            case PROP_ENDPOINT_TOKEN_AUTH_METHOD:
                returnValue = clientConfiguration.getTokenEndpointAuthMethod();
                break;
            case PROP_ENDPOINT_USERINFO_METHOD:
                returnValue = clientConfiguration.getUserInfoEndpointMethod();
                break;
            case PROP_ENDPOINT_USERINFO_HEADERS:
                returnValue = clientConfiguration.getUserInfoEndpointHeaders();
                break;
            case PROP_ENDPOINT_LOGOUT_METHOD:
                returnValue = clientConfiguration.getLogoutEndpointMethod();
                break;
            case PROP_ENDPOINT_RESGISTER_TOKEN:
                returnValue = clientConfiguration.getRegisterEndpointToken();
                break;
            case PROP_SKIPPED:
                returnValue = clientConfiguration.isSkipped();
                break;
            case PROP_SCOPE:
                returnValue = clientConfiguration.getScope();
                break;
            case PROP_RESPONSE_TYPE:
                returnValue = clientConfiguration.getResponseType();
                break;
            case PROP_IDTOKENCLAIMS:
                returnValue = clientConfiguration.getIdTokenClaims();
                break;
            case PROP_USERINFOCLAIMS:
                returnValue = clientConfiguration.getUserInfoClaims();
                break;
            case PROP_CLAIMS:
                returnValue = clientConfiguration.getClaims();
                break;
            case PROP_USERINFOREFRESHRATE:
                returnValue = clientConfiguration.getUserInfoRefreshRate();
                break;
            case PROP_USERINFO_SKIP:
                returnValue = clientConfiguration.getUserInfoSkip();
                break;
            case PROP_LOGOUT_REDIRECT_URL:
                returnValue = clientConfiguration.getAfterLogoutURL();
                break;
            case PROP_ENABLE_USER:
                returnValue = clientConfiguration.getEnableUser();
                break;
            case PROP_CREATE_USER:
                returnValue = clientConfiguration.isCreateUser();
                break;
            case PROP_SKIP_LOGOUT_ID_TOKEN:
                returnValue = clientConfiguration.isIdTokenSkippedFromLogout();
                break;
            case PROP_TRYLOCAL:
                returnValue = clientConfiguration.isTryLocal();
                break;
        }

        this.logger.debug("The value of configuration property [{}] is [{}]", key, returnValue);

        return getConvertedValue(returnType, returnValue);
    }

    private <T> T getConvertedValue(Type returnType, Object returnValue)
    {
        // Consider as unset:
        // * null values
        // * empty strings
        // * empty lists
        if (returnValue != null && (!(returnValue instanceof String) || StringUtils.isNotBlank((String) returnValue))
            && (!(returnValue instanceof List) || CollectionUtils.isNotEmpty((List) returnValue)))
        {
            T convertedValue = returnType != null ? this.converter.convert(returnType, returnValue) : (T) returnValue;

            this.logger.debug("  Converted to [{}]", returnValue);

            return convertedValue;
        }
        return null;
    }
}
