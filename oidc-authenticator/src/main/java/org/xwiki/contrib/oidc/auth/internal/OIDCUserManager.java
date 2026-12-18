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
import java.io.InputStream;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLConnection;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.inject.Inject;
import javax.inject.Provider;
import javax.inject.Singleton;
import javax.script.ScriptContext;
import javax.servlet.http.HttpSession;

import com.nimbusds.oauth2.sdk.AccessTokenResponse;
import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.RefreshTokenGrant;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.TokenErrorResponse;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.TokenResponse;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.token.BearerTokenError;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import com.nimbusds.oauth2.sdk.token.Tokens;
import org.apache.commons.collections4.CollectionUtils;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.apache.http.client.utils.URIBuilder;
import org.xwiki.container.Container;
import org.xwiki.container.Session;
import org.xwiki.container.servlet.ServletSession;
import org.xwiki.context.Execution;
import org.xwiki.contrib.usercommon.formatter.UserFormatter;
import org.xwiki.contrib.usercommon.formatter.UserFormatterFactory;
import org.securityfilter.realm.SimplePrincipal;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.context.concurrent.ExecutionContextRunnable;
import org.xwiki.contrib.oidc.OIDCUserInfo;
import org.xwiki.contrib.oidc.auth.internal.OIDCClientConfiguration.GroupMapping;
import org.xwiki.contrib.oidc.auth.internal.OIDCClientConfiguration.LogoutMethod;
import org.xwiki.contrib.oidc.auth.internal.session.ClientHttpSessions;
import org.xwiki.contrib.oidc.auth.internal.session.ClientProviders.ClientProvider;
import org.xwiki.contrib.oidc.auth.store.OIDCUserStore;
import org.xwiki.contrib.oidc.event.OIDCUserEventData;
import org.xwiki.contrib.oidc.event.OIDCUserUpdated;
import org.xwiki.contrib.oidc.event.OIDCUserUpdating;
import org.xwiki.contrib.oidc.provider.internal.OIDCProviderException;
import org.xwiki.contrib.oidc.provider.internal.OIDCManager;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.observation.ObservationManager;
import org.xwiki.query.QueryException;
import org.xwiki.script.ScriptContextManager;
import org.xwiki.security.authorization.AuthorizationManager;
import org.xwiki.user.SuperAdminUserReference;

import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.oauth2.sdk.GeneralException;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.nimbusds.openid.connect.sdk.LogoutRequest;
import com.nimbusds.openid.connect.sdk.UserInfoErrorResponse;
import com.nimbusds.openid.connect.sdk.UserInfoRequest;
import com.nimbusds.openid.connect.sdk.UserInfoResponse;
import com.nimbusds.openid.connect.sdk.UserInfoSuccessResponse;
import com.nimbusds.openid.connect.sdk.claims.Address;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSet;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.claims.UserInfo;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiAttachment;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.objects.classes.BaseClass;
import com.xpn.xwiki.web.XWikiRequest;

/**
 * Various tools to manipulate users.
 *
 * @version $Id$
 * @since 1.2
 */
@Component(roles = OIDCUserManager.class)
@Singleton
public class OIDCUserManager
{
    @Inject
    private Provider<XWikiContext> xcontextProvider;

    @Inject
    private OIDCClientConfiguration configuration;

    @Inject
    private OIDCIdTokenValidator idTokenValidator;

    @Inject
    private OIDCUserStore store;

    @Inject
    private ObservationManager observation;

    @Inject
    private ComponentManager componentManager;

    @Inject
    private ClientHttpSessions sessions;

    @Inject
    private OIDCSilentReauthentication silentReauthentication;

    @Inject
    private OIDCManager manager;

    @Inject
    private OIDCManager oidc;

    @Inject
    private Logger logger;

    @Inject
    private UserFormatterFactory userFormatterFactory;

    @Inject
    private Container container;

    @Inject
    private Execution execution;

    @Inject
    private ScriptContextManager scriptContextManager;

    private Executor executor = Executors.newFixedThreadPool(1);

    private static final String XWIKI_GROUP_MEMBERFIELD = "member";

    private static final String XWIKI_USER_ACTIVEFIELD = "active";

    private static final String XWIKI_GROUP_PREFIX = "XWiki.";

    private static final String LOGOUT_TEMPLATE = "oidc/client/logout.vm";

    private static final String LOGOUT_TEMPLATE_ENDPOINT = "logoutEndpoint";

    private static final String LOGOUT_TEMPLATE_PARAMETERS = "logoutParameters";

    private static final String LOGOUT_TEMPLATE_ISSUER = "logoutIssuer";

    private static final String ID_TOKEN_PARAMETER = "id_token";

    public void updateUserInfoAsync()
    {
        Map<String, Object> oidcSession = this.configuration.getOIDCSession(false);
        Session session = this.container.getSession();
        HttpSession httpSession =
            (session instanceof ServletSession) ? ((ServletSession) session).getHttpSession() : null;
        this.executor.execute(new ExecutionContextRunnable(() -> {
            try {
                // In the runnable, the http request is finished, we need to provide the session to use.
                // The execution context will be automatically removed at the end of the execution of this lambda,
                // freeing the oidc session object
                configuration.setContextOIDCSession(oidcSession);

                UserInfo userInfo = getUserInfo();
                updateUser(userInfo);
            } catch (InvalidAccessTokenException e) {
                if (httpSession != null) {
                    logger.debug("Failed to update user info while refreshing the token, invalidating the session", e);
                    this.sessions.logout(httpSession);
                } else {
                    logger.debug("Failed to update user info while refreshing the token", e);
                }
            } catch (Exception e) {
                logger.error("Failed to update user informations", e);
            }
        }, this.componentManager));
    }

    /**
     * Asynchronously update the user from the provider user information endpoint when the configured refresh rate is
     * reached.
     * <p>
     * This is also the only place where the access token stored in the session gets refreshed: it's renewed (using the
     * refresh token) only when the user information endpoint needs it. The next update date is only set once the user
     * information endpoint has been called, so when it's skipped (the user information then comes from the ID token)
     * neither the user nor the access token are ever refreshed during the session. This is fine since the access token
     * stored in the session is only used to call the user information endpoint and to download the user avatar.
     */
    public void checkUpdateUserInfo()
    {
        Date date = this.configuration.removeUserInfoExpirationDate();
        if (date != null) {
            if (date.before(new Date())) {
                this.logger.debug("Refreshing the user info");

                try {
                    updateUserInfoAsync();
                } catch (Exception e) {
                    this.logger.error("Failed to update user informations", e);
                }

                // Restart user information expiration counter
                this.configuration.resetUserInfoExpirationDate();
            } else {
                this.logger.debug("No user info refresh is needed");

                // Put back the date
                this.configuration.setUserInfoExpirationDate(date);
            }
        }
    }

    private void refreshAccessToken()
        throws GeneralException, URISyntaxException, IOException, InvalidAccessTokenException
    {
        RefreshToken refreshToken = this.configuration.getRefreshToken();
        if (refreshToken == null) {
            throw new InvalidAccessTokenException("Cannot refresh the access token because there is no refresh token");
        }

        Endpoint tokenEndpoint = this.configuration.getTokenOIDCEndpoint();
        Scope scope = this.configuration.getScope();
        URI uri = tokenEndpoint.getURI();
        RefreshTokenGrant grant = new RefreshTokenGrant(refreshToken);
        // Authenticate the client the same way as when getting the tokens at login
        ClientAuthentication clientAuth = this.configuration.getClientAuthentication();
        TokenRequest request;
        if (clientAuth != null) {
            request = new TokenRequest(uri, clientAuth, grant, scope);
        } else {
            // A public client (without secret) only indicates its identifier
            request = new TokenRequest(uri, this.configuration.getClientID(), grant, scope);
        }
        HTTPRequest httpRequest = tokenEndpoint.prepare(request.toHTTPRequest());
        HTTPResponse httpResponse = httpRequest.send();
        if (httpResponse.indicatesSuccess()) {
            TokenResponse tokenResponse = TokenResponse.parse(httpResponse);
            AccessTokenResponse successResponse = tokenResponse.toSuccessResponse();
            Tokens tokens = successResponse.getTokens();
            AccessToken accessToken = tokens.getAccessToken();
            // The provider is not required to issue a new refresh token, the current one remains valid in that case
            // (see https://datatracker.ietf.org/doc/html/rfc6749#section-6)
            if (tokens.getRefreshToken() != null) {
                refreshToken = tokens.getRefreshToken();
                OIDCTokenRequestHelper.logRefreshTokenExpiration(successResponse, this.logger);
            } else {
                this.logger.debug("The provider did not send a new refresh token, the current one is kept");
            }
            this.configuration.setAccessToken(accessToken, refreshToken);
            logger.debug("Successfully refresh the access token");

            updateIdToken(httpResponse);
        } else {
            throw new InvalidAccessTokenException(
                "Failed to refresh the access token: " + getTokenErrorReason(httpResponse));
        }
    }

    /**
     * Describe why the token endpoint rejected a request, from the OAuth2 error it sent (see
     * <a href="https://datatracker.ietf.org/doc/html/rfc6749#section-5.2">RFC 6749 section 5.2</a>), for example
     * {@code [invalid_grant] Token is not active (HTTP status [400 Bad Request])} for an expired refresh token.
     */
    private String getTokenErrorReason(HTTPResponse httpResponse)
    {
        StringBuilder reason = new StringBuilder();

        ErrorObject error;
        try {
            error = TokenErrorResponse.parse(httpResponse).getErrorObject();
        } catch (com.nimbusds.oauth2.sdk.ParseException e) {
            error = null;
        }
        if (error != null && error.getCode() != null) {
            reason.append('[').append(error.getCode()).append(']');
            if (error.getDescription() != null) {
                reason.append(' ').append(error.getDescription());
            }
            if (error.getURI() != null) {
                reason.append(" (").append(error.getURI()).append(')');
            }
        } else {
            // Not a standard OAuth2 error response, the body is the only available indication
            String body = StringUtils.abbreviate(StringUtils.normalizeSpace(httpResponse.getBody()), 500);
            reason.append(StringUtils.defaultIfBlank(body, "no error indicated by the provider"));
        }

        reason.append(" (HTTP status [").append(httpResponse.getStatusCode());
        if (StringUtils.isNotBlank(httpResponse.getStatusMessage())) {
            reason.append(' ').append(httpResponse.getStatusMessage());
        }
        reason.append("])");

        return reason.toString();
    }

    /**
     * Replace the ID token stored in the session with the one the provider may send along with a refreshed access
     * token (see OpenID Connect Core 1.0 section 12.2).
     * <p>
     * The ID token is read directly from the response instead of parsing the whole response as an OpenID Connect
     * token response, so that a broken ID token cannot make the refresh of the access token fail. Such an ID token, as
     * well as one which does not describe the same authentication as the current one, is only ignored with a warning:
     * the ID token received at authentication remains valid to identify the session.
     */
    private void updateIdToken(HTTPResponse httpResponse)
    {
        try {
            Object idTokenValue = httpResponse.getBodyAsJSONObject().get(ID_TOKEN_PARAMETER);
            if (idTokenValue == null) {
                this.logger.debug("The provider did not send a new ID token with the refreshed access token");

                return;
            }

            JWT idToken = JWTParser.parse(idTokenValue.toString());
            IDTokenClaimsSet idTokenClaims = this.idTokenValidator.validateTokenEndpointIdToken(idToken);
            this.idTokenValidator.validateRefreshedIdToken(idTokenClaims, this.configuration.getIdToken());

            this.configuration.setIdTokenJWT(idToken);
            this.configuration.setIdToken(idTokenClaims);

            this.logger.debug("Updated the ID token with the one sent with the refreshed access token");
        } catch (ParseException | GeneralException | IOException | URISyntaxException | BadJOSEException
            | JOSEException e) {
            this.logger.warn("Ignored the ID token sent by the OpenID Connect provider with the refreshed access "
                + "token, the current one is kept: {}", ExceptionUtils.getRootCauseMessage(e));
        }
    }

    public UserInfo getUserInfo() throws OIDCProviderException, IOException, URISyntaxException, GeneralException,
        JOSEException, BadJOSEException, ParseException, InvalidAccessTokenException
    {
        return getUserInfo(true);
    }

    private UserInfo getUserInfo(boolean canRefreshToken) throws OIDCProviderException, IOException, URISyntaxException,
        GeneralException, JOSEException, BadJOSEException, ParseException, InvalidAccessTokenException
    {
        AccessToken accessToken = getAccessToken(canRefreshToken);

        Endpoint userInfoEndpoint = this.configuration.getUserInfoOIDCEndpoint();

        // Get OIDC user info
        UserInfoRequest userinfoRequest =
            new UserInfoRequest(userInfoEndpoint.getURI(), this.configuration.getUserInfoEndPointMethod(), accessToken);
        HTTPRequest userinfoHTTP = userinfoRequest.toHTTPRequest();
        userInfoEndpoint.prepare(userinfoHTTP);
        // Don't log the values of the headers, they contain the access token
        this.logger.debug("OIDC user info request ({}:{}, headers {})", userinfoHTTP.getMethod(),
            userinfoHTTP.getURL(), userinfoHTTP.getHeaderMap().keySet());
        HTTPResponse httpResponse = userinfoHTTP.send();
        this.logger.debug("OIDC user info response ({})", httpResponse.getBody());
        UserInfoResponse userinfoResponse = UserInfoResponse.parse(httpResponse);

        if (!userinfoResponse.indicatesSuccess()) {
            UserInfoErrorResponse errorResponse = userinfoResponse.toErrorResponse();
            if (BearerTokenError.INVALID_TOKEN.equals(errorResponse.getErrorObject())) {
                // invalid_token happens when the access token is expired
                // See https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
                this.logger.debug("OIDC user info endpoint replied with an invalid token error, "
                    + "trying to refresh the access token...");
                if (canRefreshToken) {
                    refreshAccessToken();
                    return getUserInfo(false);
                }
            }
            UserInfoErrorResponse error = (UserInfoErrorResponse) userinfoResponse;
            throw new OIDCProviderException("Failed to get user info", error.getErrorObject());
        }

        // Restart user information expiration counter
        this.configuration.resetUserInfoExpirationDate();

        UserInfoSuccessResponse userinfoSuccessResponse = (UserInfoSuccessResponse) userinfoResponse;

        UserInfo userinfo = userinfoSuccessResponse.getUserInfo();
        // If userinfo is null, it means it was sent as a JWT
        if (userinfo == null) {
            ClientProvider clientProvider = this.configuration.getClientProvider();

            if (clientProvider != null) {
                JWT jwt = userinfoSuccessResponse.getUserInfoJWT();
                userinfo = UserInfoValidator.create(clientProvider.getMetadata(),
                    this.configuration.createClientInformation(jwt), this.oidc.getJWKSource()).validate(jwt);
            } else {
                // TODO: add support for null ClientProvider
                userinfo = new UserInfo(userinfoSuccessResponse.getUserInfoJWT().getJWTClaimsSet());
            }
        } else {
            this.logger.debug("The OIDC user info is a JSON");
        }

        if (this.logger.isDebugEnabled()) {
            this.logger.debug("The OIDC user info is: {}", userinfo);
        }

        return userinfo;
    }

    private AccessToken getAccessToken(boolean canRefreshToken)
        throws GeneralException, URISyntaxException, IOException, InvalidAccessTokenException
    {
        if (canRefreshToken && configuration.isAccessTokenExpired()) {
            logger.debug("The access token is expired, refreshing...");
            refreshAccessToken();
        }

        return this.configuration.getAccessToken();
    }

    private void checkAllowedGroups(List<String> providerGroups) throws OIDCProviderException
    {
        this.logger.debug("Checking allowed groups");

        if (providerGroups != null) {
            // Check allowed groups
            List<String> allowedGroups = this.configuration.getAllowedGroups();

            if (allowedGroups != null) {
                this.logger.debug("Configured allowed groups: [{}]", allowedGroups);

                if (!CollectionUtils.containsAny(providerGroups, allowedGroups)) {
                    this.logger.debug("User is not allowed");

                    // Allowed groups have priority over forbidden groups
                    throw new OIDCUserNotAllowedException(
                        "The user is not allowed to authenticate because it's not a member of the following groups: "
                            + allowedGroups);
                }

                return;
            } else {
                this.logger.debug("No allowed group configured");
            }

            // Check forbidden groups
            List<String> forbiddenGroups = this.configuration.getForbiddenGroups();
            if (forbiddenGroups != null) {
                this.logger.debug("Configured forbidden groups: [{}]", allowedGroups);

                if (CollectionUtils.containsAny(providerGroups, forbiddenGroups)) {
                    this.logger.debug("User is not allowed");

                    throw new OIDCUserNotAllowedException(
                        "The user is not allowed to authenticate because it's a member of one of the following groups: "
                            + forbiddenGroups);
                }
            } else {
                this.logger.debug("No forbidden group configured");
            }
        }
    }

    private <T> T getClaim(String claim, ClaimsSet claims)
    {
        T value = (T) claims.getClaim(claim);

        // When it's not a proper OIDC claim try to find in a sub element of the JSON
        if (value == null) {
            value = (T) getJSONElement(claim, claims.toJSONObject());
        }

        return value;
    }

    private <T> T getJSONElement(String pattern, Map<String, ?> json)
    {
        int index = pattern.indexOf('.');

        String key;
        String patternEnd;
        if (index != -1) {
            key = pattern.substring(0, index);
            patternEnd = pattern.length() == (index + 1) ? null : pattern.substring(index + 1);
        } else {
            key = pattern;
            patternEnd = null;
        }

        Object value = json.get(key);

        if (patternEnd == null) {
            return (T) value;
        }

        if (value instanceof Map) {
            return (T) getJSONElement(patternEnd, (Map) value);
        }

        return (T) value;
    }

    public SimplePrincipal updateUser(UserInfo userInfo)
        throws XWikiException, QueryException, OIDCProviderException, MalformedURLException
    {
        return updateUser(this.configuration.getIdToken(), userInfo);
    }

    /**
     * Create or update the XWiki user from the passed claims, without reading the ID token from the session.
     *
     * @param idToken the claims identifying the user (issuer and subject), and possibly containing the groups
     * @param userInfo the claims describing the user
     * @return the XWiki user
     * @throws XWikiException when failing to create or update the user
     * @throws QueryException when failing to search for the user
     * @throws OIDCProviderException when the user is not allowed to authenticate
     * @throws MalformedURLException when failing to get the user avatar
     * @since 2.32.0
     */
    public SimplePrincipal updateUser(IDTokenClaimsSet idToken, UserInfo userInfo)
        throws XWikiException, QueryException, OIDCProviderException, MalformedURLException
    {
        // Get provider groups
        List<String> providerGroups = getProviderGroups(idToken, userInfo);

        // Check allowed/forbidden groups
        checkAllowedGroups(providerGroups);

        Map<String, String> variables = createFormatMap(idToken, userInfo);
        Pattern forbiddenPattern = this.configuration.getSubjectForbiddenPattern();
        String forbiddenReplacement = this.configuration.getSubjectForbiddenReplacement();
        UserFormatter userFormatter = userFormatterFactory.create(variables, forbiddenPattern, forbiddenReplacement);

        String formattedSubject = userFormatter.format(this.configuration.getSubjectFormater());

        XWikiDocument userDocument = this.store.searchDocument(idToken.getIssuer().getValue(), formattedSubject);

        XWikiDocument modifiableDocument;
        if (userDocument == null) {
            if (!this.configuration.isCreateUser()) {
                throw new OIDCUserNotAllowedException(
                    "The user is not allowed to authenticate because it does not have an existing account"
                        + " and automatic user creation is disabled");
            }

            userDocument = getNewUserDocument(userFormatter);

            modifiableDocument = userDocument;
        } else {
            // Do modification through another XWikiDocument to make sure to only modify real data and not plumbing
            // metadata (like author), to avoid impacting the rights of the document
            modifiableDocument = userDocument.clone();
        }

        XWikiContext xcontext = this.xcontextProvider.get();

        // Set user fields
        BaseClass userClass = xcontext.getWiki().getUserClass(xcontext);
        BaseObject userObject = modifiableDocument.getXObject(userClass.getDocumentReference(), true, xcontext);

        // Address
        Address address = userInfo.getAddress();
        if (address != null) {
            userObject.set("address", address.getFormatted(), xcontext);
        }

        // Email
        if (userInfo.getEmailAddress() != null) {
            userObject.set("email", userInfo.getEmailAddress(), xcontext);
        }

        // Last name
        if (userInfo.getFamilyName() != null) {
            userObject.set("last_name", userInfo.getFamilyName(), xcontext);
        }

        // First name
        if (userInfo.getGivenName() != null) {
            userObject.set("first_name", userInfo.getGivenName(), xcontext);
        }

        // Phone
        if (userInfo.getPhoneNumber() != null) {
            userObject.set("phone", userInfo.getPhoneNumber(), xcontext);
        }

        // Default locale
        if (userInfo.getLocale() != null) {
            userObject.set("default_language", Locale.forLanguageTag(userInfo.getLocale()).toString(), xcontext);
        }

        // Time Zone
        if (userInfo.getZoneinfo() != null) {
            userObject.set("timezone", userInfo.getZoneinfo(), xcontext);
        }

        // Website
        if (userInfo.getWebsite() != null) {
            userObject.set("blog", userInfo.getWebsite().toString(), xcontext);
        }

        // Avatar
        if (userInfo.getPicture() != null) {
            try {
                String filename = FilenameUtils.getName(userInfo.getPicture().toString());
                URLConnection connection = userInfo.getPicture().toURL().openConnection();
                AccessToken accessToken = this.configuration.getAccessToken();
                if (accessToken != null) {
                    connection.setRequestProperty("Authorization", accessToken.toAuthorizationHeader());
                }
                connection.setRequestProperty("User-Agent", this.getClass().getPackage().getImplementationTitle() + '/'
                    + this.getClass().getPackage().getImplementationVersion());

                try (InputStream content = connection.getInputStream()) {
                    // Get the maximum attachment size
                    int filenameSizeLimit =
                        xcontext.getWiki().getStore().getLimitSize(xcontext, XWikiAttachment.class, "filename");
                    if (filename.length() > filenameSizeLimit) {
                        // If the provided file name is too long, use an arbitrary one
                        filename = "oidc-avatar";
                        String ext = FilenameUtils.getExtension(filename);
                        if (ext.length() < 10) {
                            filename += '.' + ext;
                        }
                    }

                    // Update the attachment content
                    XWikiAttachment attachment = modifiableDocument.setAttachment(filename, content, xcontext);

                    // Calculate the attachment mime type
                    attachment.resetMimeType(xcontext);
                }
                userObject.set("avatar", filename, xcontext);
            } catch (IOException e) {
                this.logger.debug("Failed to get user avatar from URL [{}]: {}", userInfo.getPicture(),
                    ExceptionUtils.getRootCauseMessage(e));
            }
        }

        // XWiki claims
        updateXWikiClaims(modifiableDocument, userClass, userObject, userInfo, xcontext);

        // Set OIDC fields
        this.store.updateOIDCUser(modifiableDocument, idToken.getIssuer().getValue(), formattedSubject);

        // Configured user mapping
        updateUserMapping(modifiableDocument, userClass, userObject, xcontext, userFormatter);

        // Data to send with the event
        OIDCUserEventData eventData =
            new OIDCUserEventData(new NimbusOIDCIdToken(idToken), new NimbusOIDCUserInfo(userInfo));

        // Notify
        this.observation.notify(new OIDCUserUpdating(modifiableDocument.getDocumentReference()), modifiableDocument,
            eventData);

        boolean userUpdated = false;

        // Save
        if (userDocument.isNew()) {
            userUpdated = true;

            // Save the new document
            xcontext.getWiki().saveDocument(userDocument, "Create user from OpenID Connect", xcontext);

            // Now let's add the new user to default groups (usually, XWiki.XWikiAllGroup)
            xcontext.getWiki().setUserDefaultGroup(userDocument.getFullName(), xcontext);
        } else {
            // Avoid modifying the document coming from the cache
            userDocument = userDocument.clone();

            // Use apply to only modify real data and not plumbing metadata (like author), to avoid impacting the rights
            // of the document
            if (userDocument.apply(modifiableDocument)) {
                userUpdated = true;

                // Save the modifications
                xcontext.getWiki().saveDocument(userDocument, "Update user from OpenID Connect", xcontext);
            }
        }

        // Sync user groups with the provider
        if (this.configuration.isGroupSync()) {
            userUpdated |= updateGroupMembership(providerGroups, userDocument, xcontext);
        }

        // Notify
        if (userUpdated) {
            this.observation.notify(new OIDCUserUpdated(userDocument.getDocumentReference()), userDocument, eventData);
        }

        return new SimplePrincipal(userDocument.getPrefixedFullName());
    }

    private void updateUserMapping(XWikiDocument userDocument, BaseClass userClass, BaseObject userObject,
        XWikiContext xcontext, UserFormatter userFormatter)
    {
        this.logger.debug("Updating User mapping");

        Map<String, String> mapping = this.configuration.getUserMapping();
        if (mapping != null) {
            for (Map.Entry<String, String> entry : mapping.entrySet()) {
                String xwikiProperty = entry.getKey();
                String oidcFormat = entry.getValue();

                String oidcValue = userFormatter.format(oidcFormat);

                setValue(userDocument, userClass, userObject, xwikiProperty, oidcValue, xcontext);
            }
        }
    }

    private List<String> getProviderGroups(IDTokenClaimsSet idToken, UserInfo userInfo)
    {
        String groupClaim = this.configuration.getGroupClaim();

        List<String> providerGroups = null;
        if (groupClaim != null) {
            this.logger.debug("Getting groups sent by the provider associated with claim [{}]", groupClaim);

            Object providerGroupsObj = getClaim(groupClaim, userInfo);

            if (providerGroupsObj == null) {
                // Group claim not found in userInfo Token; try idToken (Azure AD)
                this.logger.debug("Groups claim not found in userInfo token. Trying idToken");

                providerGroupsObj = getClaim(groupClaim, idToken);
            }

            if (providerGroupsObj != null) {
                if (this.configuration.getGroupSeparator() != null) {
                    providerGroups = Arrays.asList(
                        StringUtils.split(providerGroupsObj.toString(), this.configuration.getGroupSeparator()));
                } else {
                    providerGroups = (List<String>) providerGroupsObj;
                }
                String groupPrefix = this.configuration.getGroupPrefix();
                if (!StringUtils.isEmpty(groupPrefix)) {
                    providerGroups = providerGroups.stream().filter(item -> item.startsWith(groupPrefix))
                        .map(item -> StringUtils.replace(item, groupPrefix, "")).collect(Collectors.toList());
                }

                this.logger.debug("The provider sent the following groups: {}", providerGroups);
            } else {
                this.logger.debug(
                    "The provider did not sent value for the group claim. Assuming the user belongs to no group.");
            }

            // Some providers don't not make the distinction between empty list and no value so assuming that the
            // minimum is empty list if the claim is enabled
            if (providerGroups == null) {
                providerGroups = Collections.emptyList();
            }
        } else {
            this.logger.debug("Not group claim is configured");
        }

        return providerGroups;
    }

    private boolean updateGroupMembership(List<String> providerGroups, XWikiDocument userDocument,
        XWikiContext xcontext) throws XWikiException
    {
        if (providerGroups != null) {
            return syncXWikiGroupsMembership(userDocument.getFullName(), providerGroups, xcontext);
        }

        return false;
    }

    /**
     * Remove user name from provided XWiki group.
     *
     * @param xwikiUserName the full name of the user.
     * @param xwikiGroupName the name of the group.
     * @param context the XWiki context.
     */
    protected void removeUserFromXWikiGroup(String xwikiUserName, String xwikiGroupName, XWikiContext context)
    {
        this.logger.debug("Removing user from [{}] ...", xwikiGroupName);

        try {
            BaseClass groupClass = context.getWiki().getGroupClass(context);

            synchronized (this) {
                // Get the XWiki document holding the objects comprising the group membership list
                XWikiDocument groupDoc = context.getWiki().getDocument(xwikiGroupName, context);

                // Clone the cached group document to avoid messing with other threads
                groupDoc = groupDoc.clone();

                // Get and remove the specific group membership object for the user
                BaseObject groupObj =
                    groupDoc.getXObject(groupClass.getDocumentReference(), XWIKI_GROUP_MEMBERFIELD, xwikiUserName);
                groupDoc.removeXObject(groupObj);

                // Save modifications
                context.getWiki().saveDocument(groupDoc, context);
            }
        } catch (Exception e) {
            this.logger.error("Failed to remove user [{}] from group [{}]", xwikiUserName, xwikiGroupName, e);
        }
    }

    /**
     * Add user name into provided XWiki group.
     *
     * @param xwikiUserName the full name of the user.
     * @param xwikiGroupName the name of the group.
     * @param context the XWiki context.
     */
    protected synchronized void addUserToXWikiGroup(String xwikiUserName, String xwikiGroupName, XWikiContext context)
    {
        try {
            BaseClass groupClass = context.getWiki().getGroupClass(context);

            this.logger.debug("Adding user [{}] to xwiki group [{}]", xwikiUserName, xwikiGroupName);

            synchronized (this) {
                // Get document representing group
                XWikiDocument groupDoc = context.getWiki().getDocument(xwikiGroupName, context);

                // Clone the cached group document to avoid messing with other threads
                groupDoc = groupDoc.clone();

                // Make extra sure the group cannot contain duplicate (even if this method is not supposed to be called
                // in this case)
                List<BaseObject> xobjects = groupDoc.getXObjects(groupClass.getDocumentReference());
                if (xobjects != null) {
                    for (BaseObject memberObj : xobjects) {
                        if (memberObj != null) {
                            String existingMember = memberObj.getStringValue(XWIKI_GROUP_MEMBERFIELD);
                            if (existingMember != null && existingMember.equals(xwikiUserName)) {
                                this.logger.warn("User [{}] already exist in group [{}]", xwikiUserName,
                                    groupDoc.getDocumentReference());
                                return;
                            }
                        }
                    }
                }

                // Add a member object to document
                BaseObject memberObj = groupDoc.newXObject(groupClass.getDocumentReference(), context);
                Map<String, String> map = new HashMap<>();
                map.put(XWIKI_GROUP_MEMBERFIELD, xwikiUserName);
                groupClass.fromMap(map, memberObj);

                // Save modifications
                context.getWiki().saveDocument(groupDoc, context);
            }

            this.logger.debug("Finished adding user [{}] to xwiki group [{}]", xwikiUserName, xwikiGroupName);
        } catch (Exception e) {
            this.logger.error("Failed to add a user [{}] to a group [{}]", xwikiUserName, xwikiGroupName, e);
        }
    }

    /**
     * Synchronize user XWiki membership with the Open ID xwiki_groups claim.
     *
     * @param xwikiUserName the name of the user.
     * @param providerGroups the Open ID xwiki_groups claim.
     * @param context the XWiki context.
     * @throws XWikiException error when synchronizing user membership.
     */
    public Boolean syncXWikiGroupsMembership(String xwikiUserName, List<String> providerGroups, XWikiContext context)
        throws XWikiException
    {
        Boolean userUpdated = false;
        this.logger.debug("Updating group membership for the user [{}]", xwikiUserName);

        Collection<String> xwikiUserGroupList =
            context.getWiki().getGroupService(context).getAllGroupsNamesForMember(xwikiUserName, 0, 0, context);

        this.logger.debug("The user belongs to following XWiki groups: {}", xwikiUserGroupList);

        GroupMapping groupMapping = this.configuration.getGroupMapping();
        Pattern mappingIncludePattern = this.configuration.getGroupMappingIncludePattern();
        Pattern mappingExcludePattern = this.configuration.getGroupMappingExcludePattern();

        // Add missing group membership
        for (String providerGroupName : providerGroups) {
            if (groupMapping == null) {
                String xwikiGroup = this.configuration.toXWikiGroup(providerGroupName);
                if (groupMatchesMappingRegex(xwikiGroup, mappingIncludePattern, mappingExcludePattern)
                    && !xwikiUserGroupList.contains(xwikiGroup)) {
                    addUserToXWikiGroup(xwikiUserName, xwikiGroup, context);
                    userUpdated = true;
                }
            } else {
                Set<String> mappedGroups = groupMapping.fromProvider(providerGroupName);
                if (mappedGroups != null) {
                    for (String mappedGroup : mappedGroups) {
                        if (!xwikiUserGroupList.contains(mappedGroup)) {
                            addUserToXWikiGroup(xwikiUserName, mappedGroup, context);
                            userUpdated = true;
                        }
                    }
                }
            }
        }

        // Remove group membership
        for (String xwikiGroupName : xwikiUserGroupList) {
            if (groupMapping == null) {
                // Remove the user if:
                // * the user is not part of the associated oidc groups returned by the provided
                // * and the group is not part of configured initial groups (it would
                // be inconsistent with the fact that all new users are supposed to be in them)
                // * the group on XWiki matches the regex for groups to be mapped, if any such configuration is present
                if (!this.configuration.getInitialXWikiGroups().contains(xwikiGroupName)
                    && !providerGroups.contains(xwikiGroupName)
                    && !providerGroups.contains(xwikiGroupName.substring(XWIKI_GROUP_PREFIX.length()))
                    && groupMatchesMappingRegex(xwikiGroupName, mappingIncludePattern, mappingExcludePattern)) {
                    removeUserFromXWikiGroup(xwikiUserName, xwikiGroupName, context);
                    userUpdated = true;
                }
            } else {
                Set<String> mappedGroups = groupMapping.fromXWiki(xwikiGroupName);
                if (mappedGroups != null && !CollectionUtils.containsAny(providerGroups, mappedGroups)) {
                    removeUserFromXWikiGroup(xwikiUserName, xwikiGroupName, context);
                    userUpdated = true;
                }
            }
        }

        return userUpdated;

    }

    /**
     * Checks if a group name matches the mapping regular expressions. If both inclusions and exclusions are present,
     * the group name needs to match the inclusion and not match the exclusions. If only one is present, then only
     * matching inclusion or nor matching exclusion is checked. If none is present, any group name matches.<br>
     * Note: this regex applies to the group name after application of the groups prefix configuration, if any.
     *
     * @param includePattern regex of group names to include in the mapping
     * @param excludePattern regex of group names to exclude from the mapping
     * @return true if the group name matches the regular expressions, false otherwise.
     */
    private boolean groupMatchesMappingRegex(String groupName, Pattern includePattern, Pattern excludePattern)
    {
        this.logger.debug("Checking if group name {} matches inclusion {} and exclusion {}", groupName, includePattern,
            excludePattern);

        if (includePattern != null && !includePattern.matcher(groupName).matches()) {
            this.logger.debug("    Match faiure: group name {} doesn't match the inclusion regex {}", groupName,
                includePattern);

            return false;
        }

        // either matches the inclusion or there is no inclusion, check the exclusion
        if (excludePattern != null && excludePattern.matcher(groupName).matches()) {
            this.logger.debug("    Match faiure: group name {} matches the exclusion regex {}", groupName,
                excludePattern);

            return false;
        }

        // either matches both or there is no inclusion or exclusion mentioned
        this.logger.debug("    Match success: group name {} passes both inclusion and exclusion, or none is specified",
            groupName);

        return true;
    }

    private void updateXWikiClaims(XWikiDocument userDocument, BaseClass userClass, BaseObject userObject,
        UserInfo userInfo, XWikiContext xcontext)
    {
        this.logger.debug("Updating XWiki claims");

        for (Map.Entry<String, Object> entry : userInfo.toJSONObject().entrySet()) {
            if (entry.getKey().startsWith(OIDCUserInfo.CLAIMPREFIX_XWIKI_USER)) {
                String xwikiKey = entry.getKey().substring(OIDCUserInfo.CLAIMPREFIX_XWIKI_USER.length());

                setValue(userDocument, userClass, userObject, xwikiKey, entry.getValue(), xcontext);
            }
        }
    }

    private void setValue(XWikiDocument userDocument, BaseClass userClass, BaseObject userObject, String xwikiKey,
        Object value, XWikiContext xcontext)
    {
        // Try in the user object
        if (userClass.getField(xwikiKey) != null) {
            setValue(userObject, xwikiKey, value, xcontext);

            return;
        }

        // Try in the whole user document
        BaseObject xobject = userDocument.getFirstObject(xwikiKey);
        if (xobject != null) {
            setValue(xobject, xwikiKey, value, xcontext);
        }
    }

    private void setValue(BaseObject xobject, String key, Object value, XWikiContext xcontext)
    {
        Object cleanValue;

        if (value instanceof List) {
            cleanValue = value;
        } else {
            // Go through String to be safe
            // TODO: find a more effective converter (the best would be to userObject#set to be stronger)
            cleanValue = Objects.toString(value);
        }

        xobject.set(key, cleanValue, xcontext);
    }

    private XWikiDocument getNewUserDocument(UserFormatter userFormatter) throws XWikiException, OIDCProviderException
    {
        XWikiContext xcontext = this.xcontextProvider.get();
        BaseClass userClass = xcontext.getWiki().getUserClass(xcontext);

        // TODO: add support for subwikis
        SpaceReference spaceReference = new SpaceReference(xcontext.getMainXWiki(), "XWiki");

        // Generate default document name
        userFormatter.setForbiddenPattern(this.configuration.getXWikiUserNameForbiddenPattern());
        userFormatter.setForbiddenReplacement(this.configuration.getXWikiUserNameForbiddenReplacement());
        String documentName = userFormatter.format(this.configuration.getXWikiUserNameFormater());

        if (StringUtils.isEmpty(documentName)) {
            throw new OIDCProviderException("The user document name resulting from the format ["
                + this.configuration.getXWikiUserNameFormater() + "] is empty");
        }

        // Find not already existing document, which would not be interpreted as the superadmin user
        DocumentReference reference = new DocumentReference(documentName, spaceReference);
        XWikiDocument document = xcontext.getWiki().getDocument(reference, xcontext);
        for (int index = 0; !document.isNew()
            || StringUtils.equalsIgnoreCase(reference.getName(), AuthorizationManager.SUPERADMIN_USER); ++index) {
            reference = new DocumentReference(documentName + '-' + index, spaceReference);

            document = xcontext.getWiki().getDocument(reference, xcontext);
        }

        // Initialize document
        document.getAuthors().setCreator(SuperAdminUserReference.INSTANCE);
        document.getAuthors().setContentAuthor(SuperAdminUserReference.INSTANCE);
        document.getAuthors().setEffectiveMetadataAuthor(SuperAdminUserReference.INSTANCE);
        document.getAuthors().setOriginalMetadataAuthor(SuperAdminUserReference.INSTANCE);
        xcontext.getWiki().protectUserPage(document.getFullName(), this.configuration.getUserOwnProfileRights(),
            document, xcontext);

        BaseObject userObject = document.getXObject(userClass.getDocumentReference(), true, xcontext);
        userObject.setIntValue(XWIKI_USER_ACTIVEFIELD, configuration.getEnableUser() ? 1 : 0);

        return document;
    }

    private Map<String, String> createFormatMap(IDTokenClaimsSet idToken, UserInfo userInfo)
        throws MalformedURLException
    {
        Map<String, String> formatMap = new HashMap<>();

        // User information
        formatMap.put("oidc.user.subject", userInfo.getSubject().getValue());
        if (userInfo.getPreferredUsername() != null) {
            formatMap.put("oidc.user.preferredUsername", userInfo.getPreferredUsername());
        } else {
            formatMap.put("oidc.user.preferredUsername", userInfo.getSubject().getValue());
        }
        formatMap.put("oidc.user.mail", userInfo.getEmailAddress() == null ? "" : userInfo.getEmailAddress());
        formatMap.put("oidc.user.familyName", userInfo.getFamilyName());
        formatMap.put("oidc.user.givenName", userInfo.getGivenName());

        // Provider
        String providerString = this.configuration.getProvider();
        if (providerString != null) {
            URL providerURL = new URL(providerString);
            formatMap.put("oidc.provider", providerURL.toString());
            formatMap.put("oidc.provider.host", providerURL.getHost());
            formatMap.put("oidc.provider.path", providerURL.getPath());
            formatMap.put("oidc.provider.protocol", providerURL.getProtocol());
            formatMap.put("oidc.provider.port", String.valueOf(providerURL.getPort()));
        }

        // Issuer
        formatMap.put("oidc.issuer", idToken.getIssuer().getValue());
        try {
            URI issuerURI = new URI(idToken.getIssuer().getValue());
            formatMap.put("oidc.issuer.host", issuerURI.getHost());
            formatMap.put("oidc.issuer.path", issuerURI.getPath());
            formatMap.put("oidc.issuer.scheme", issuerURI.getScheme());
            formatMap.put("oidc.issuer.port", String.valueOf(issuerURI.getPort()));
        } catch (URISyntaxException e) {
            // TODO: log something ?
        }

        // Inject the whole JSON
        addJSON("oidc.user.", userInfo.toJSONObject(), formatMap);
        addJSON("oidc.idtoken.", idToken.toJSONObject(), formatMap);

        return formatMap;
    }

    private void addJSON(String prefix, Map<String, ?> json, Map<String, String> formatMap)
    {
        for (Map.Entry<String, ?> entry : json.entrySet()) {
            if (entry.getValue() != null) {
                if (entry.getValue() instanceof Map) {
                    addJSON(prefix + entry.getKey() + '.', (Map) entry.getValue(), formatMap);
                } else {
                    formatMap.put(prefix + entry.getKey(), entry.getValue().toString());
                }
            }
        }
    }

    public void logout() throws URISyntaxException, GeneralException, IOException
    {
        XWikiRequest request = this.xcontextProvider.get().getRequest();

        // Remember a few information before cleaning the session
        Endpoint logoutEndpoint = this.configuration.getLogoutOIDCEndpoint();
        ClientID clientID = this.configuration.getClientID();
        JWT idToken = this.configuration.getIdTokenJWT();

        // Don't silently authenticate the user again when coming back
        this.silentReauthentication.forget();

        // Logout the provider if configured, otherwise just logout locally
        try {
            if (logoutEndpoint != null && clientID != null) {
                logoutProvider(logoutEndpoint, clientID, idToken);
            }
        } catch (Exception e) {
            this.logger.error("Failed to perform OIDC RP-initiated log-out.", e);
        } finally {
            // Make sure the session is free from anything related to a previously authenticated user (i.e. in case we
            // are just after a logout)
            this.sessions.logout(request.getSession());
        }
    }

    private void logoutProvider(Endpoint logoutEndpoint, ClientID clientID, JWT idToken) throws Exception
    {
        XWikiContext context = this.xcontextProvider.get();

        URI redirectURI;
        String xredirect = this.configuration.getLogoutRedirectURL(context.getRequest().getParameter("xredirect"));
        if (xredirect != null) {
            if (xredirect.startsWith("/")) {
                URL serverURL = context.getURLFactory().getServerURL(context);
                URIBuilder xredirectBuilder = new URIBuilder(serverURL.toURI());
                xredirectBuilder.removeQuery();
                xredirectBuilder.setPath(xredirect);
                redirectURI = xredirectBuilder.build();
            } else {
                redirectURI = new URI(xredirect);
            }
        } else {
            // If no redirect is provided, redirect to wiki home page
            redirectURI = new URI(context.getWiki().getURL(context.getWikiReference(), "view", context));
        }

        JWT idTokenHint = this.configuration.skipIdTokenFromLogout() ? null : idToken;

        LogoutMethod logoutMethod = this.configuration.getLogoutEndPointMethod();

        this.logger.debug("Logging out from the OpenID Connect provider with method [{}] (logout endpoint [{}], "
            + "redirect URI [{}], ID token hint included: [{}])", logoutMethod, logoutEndpoint.getURI(), redirectURI,
            idTokenHint != null);

        if (logoutMethod == LogoutMethod.SERVER) {
            logoutProviderFromServer(logoutEndpoint, clientID, idTokenHint, redirectURI);
        } else {
            logoutProviderFromBrowser(logoutMethod, logoutEndpoint, clientID, idTokenHint, redirectURI, context);
        }
    }

    /**
     * Make the browser send the logout request to the provider, as expected by the OpenID Connect RP-Initiated Logout
     * specification. The provider then redirects the browser to the passed redirect URI.
     */
    private void logoutProviderFromBrowser(LogoutMethod logoutMethod, Endpoint logoutEndpoint, ClientID clientID,
        JWT idTokenHint, URI redirectURI, XWikiContext context) throws Exception
    {
        LogoutRequest logoutRequest =
            new LogoutRequest(logoutEndpoint.getURI(), idTokenHint, null, clientID, redirectURI, null, null);

        if (logoutMethod == LogoutMethod.POST) {
            submitLogoutRequest(logoutRequest, context);
        } else {
            // Redirect to the provider
            this.manager.redirect(logoutRequest.toURI().toString(), true);
        }
    }

    /**
     * Send the logout request to the provider directly from XWiki.
     * <p>
     * This is not part of the OpenID Connect RP-Initiated Logout specification, which expects the browser to send the
     * request: the provider usually identifies the session to end through the browser cookies. Without them, the ID
     * token passed as {@code id_token_hint} is the only thing the provider can use, so the request is not sent when
     * there is none. A provider which does not end the session it indicates still answers with a success, so a
     * success does not guarantee that the user is logged out from the provider.
     * <p>
     * When a secret is configured, the client is authenticated with the same method as for the token endpoint.
     * <p>
     * A failure only produces a warning: the user must still be logged out from XWiki. Since the provider is not
     * involved in the navigation, XWiki then redirects the browser to the passed redirect URI itself.
     */
    private void logoutProviderFromServer(Endpoint logoutEndpoint, ClientID clientID, JWT idTokenHint,
        URI redirectURI) throws GeneralException, IOException, URISyntaxException
    {
        if (idTokenHint == null) {
            this.logger.warn("Skipped the server side logout from the OpenID Connect provider because there is no ID "
                + "token to indicate the session to end (it is either missing or excluded by the configuration).");
        } else {
            HTTPRequest httpRequest = createServerLogoutHTTPRequest(logoutEndpoint, clientID, idTokenHint);

            try {
                HTTPResponse httpResponse = httpRequest.send();

                int status = httpResponse.getStatusCode();
                if (status >= 200 && status < 400) {
                    // A redirect can indicate that the provider expects some interaction from the user (for example
                    // a logout confirmation page), so its location helps understand what the provider did
                    this.logger.debug("The OpenID Connect provider logout endpoint [{}] answered with status [{}] "
                        + "(location [{}])", logoutEndpoint.getURI(), status, httpResponse.getLocation());
                } else {
                    this.logger.warn("The OpenID Connect provider logout endpoint [{}] answered with status [{}]: the "
                        + "user might still be logged in on the provider side", logoutEndpoint.getURI(), status);
                }
            } catch (IOException e) {
                this.logger.warn("Failed to send the logout request to the OpenID Connect provider logout endpoint "
                    + "[{}], the user might still be logged in on the provider side: {}", logoutEndpoint.getURI(),
                    ExceptionUtils.getRootCauseMessage(e));
            }
        }

        this.logger.debug("Redirecting the browser to [{}] after the server side logout", redirectURI);

        this.manager.redirect(redirectURI.toString(), true);
    }

    private HTTPRequest createServerLogoutHTTPRequest(Endpoint logoutEndpoint, ClientID clientID, JWT idTokenHint)
        throws GeneralException, IOException, URISyntaxException
    {
        // Authenticate the client the same way as for the token endpoint, since the request does not come from the
        // browser of the user anymore
        ClientAuthentication clientAuthentication = this.configuration.getClientAuthentication();

        // There is no post_logout_redirect_uri since the provider does not redirect anything, and the client
        // authentication already indicates the client when there is one
        LogoutRequest logoutRequest = new LogoutRequest(logoutEndpoint.getURI(), idTokenHint, null,
            clientAuthentication == null ? clientID : null, null, null, null);

        HTTPRequest httpRequest = new HTTPRequest(HTTPRequest.Method.POST, logoutEndpoint.getURI());
        httpRequest.setEntityContentType(ContentType.APPLICATION_URLENCODED);
        httpRequest.setBody(URLUtils.serializeParameters(logoutRequest.toParameters()));
        if (clientAuthentication != null) {
            clientAuthentication.applyTo(httpRequest);
        }
        logoutEndpoint.prepare(httpRequest);
        // A redirect would be meant for a browser
        httpRequest.setFollowRedirects(false);

        // Only the parameter names are logged since the ID token and the client secret should not end up in the logs
        this.logger.debug("Sending the logout request to the OpenID Connect provider logout endpoint [{}] with the "
            + "parameters {} and the client authentication method [{}]", logoutEndpoint.getURI(),
            logoutRequest.toParameters().keySet(),
            clientAuthentication != null ? clientAuthentication.getMethod().getValue() : "none");

        return httpRequest;
    }

    /**
     * Send the logout request to the provider with a POST, as allowed by the RP-Initiated Logout specification.
     * <p>
     * The request has to be sent by the browser, since the provider needs the cookies identifying the session to close
     * and ends the flow by redirecting the browser to the post logout URI. A redirect can only produce a GET, so a form
     * submitting itself is sent to the browser instead. The submit button is a visible fallback for the cases where the
     * script cannot be executed.
     */
    private void submitLogoutRequest(LogoutRequest logoutRequest, XWikiContext context) throws Exception
    {
        ScriptContext scriptContext = this.scriptContextManager.getCurrentScriptContext();
        scriptContext.setAttribute(LOGOUT_TEMPLATE_ENDPOINT, logoutRequest.getEndpointURI().toString(),
            ScriptContext.GLOBAL_SCOPE);
        scriptContext.setAttribute(LOGOUT_TEMPLATE_PARAMETERS, logoutRequest.toParameters(),
            ScriptContext.GLOBAL_SCOPE);

        // The issuer is only known when a provider is configured
        Issuer issuer = this.configuration.getIssuer();
        scriptContext.setAttribute(LOGOUT_TEMPLATE_ISSUER, issuer != null ? issuer.getValue() : null,
            ScriptContext.GLOBAL_SCOPE);

        this.manager.executeTemplate(LOGOUT_TEMPLATE, context.getResponse());

        context.setFinished(true);
    }
}
