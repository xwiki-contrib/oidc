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

import java.text.ParseException;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import javax.inject.Inject;
import javax.inject.Singleton;
import javax.servlet.http.HttpServletRequest;

import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.securityfilter.realm.SimplePrincipal;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.observation.ObservationManager;
import org.xwiki.security.authentication.UserAuthenticatedEvent;
import org.xwiki.user.UserReferenceResolver;

import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.JWTClaimNames;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.claims.UserInfo;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.user.api.XWikiUser;

/**
 * Authenticate the user from an access token set in an HTTP header of the request by an authenticating gateway in front
 * of XWiki (by default {@code Authorization: Bearer <token>}). The token is trusted as if it had been received at the
 * end of an OpenID Connect authentication: the user is created or updated from its claims, the same way as from the
 * claims sent by an OpenID Connect provider.
 * <p>
 * The authentication is stateless, as for any OAuth protected resource: each request is authenticated from the token it
 * carries, and nothing is stored in the HTTP session. To avoid updating the user on every request, the users
 * authenticated from a token are remembered (by issuer and subject) until the user information refresh rate expires.
 * <p>
 * The users authenticated from a token are global users, whatever the wiki of the request: they are searched, created
 * and updated in the main wiki, with the settings of the main wiki.
 *
 * @version $Id$
 * @since 2.32.0
 */
@Component(roles = OIDCExternalTokenAuthenticator.class)
@Singleton
public class OIDCExternalTokenAuthenticator
{
    private static final String BEARER_SCHEME = "Bearer";

    /**
     * The maximum number of users remembered, to bound the memory used by the cache.
     */
    private static final int CACHE_SIZE = 10000;

    /**
     * The number of locks used to avoid updating the same user several times at the same time.
     */
    private static final int LOCK_COUNT = 64;

    @Inject
    private OIDCClientConfiguration configuration;

    @Inject
    private OIDCExternalTokenValidator validator;

    @Inject
    private OIDCUserManager users;

    @Inject
    private ObservationManager observation;

    @Inject
    private UserReferenceResolver<String> userResolver;

    @Inject
    private Logger logger;

    private final Map<String, CachedUser> cache = new ConcurrentHashMap<>();

    private final Object[] locks = new Object[LOCK_COUNT];

    private final Set<String> loggedErrors = ConcurrentHashMap.newKeySet();

    private static final class CachedUser
    {
        private final String name;

        private final long expirationDate;

        CachedUser(String name, long expirationDate)
        {
            this.name = name;
            this.expirationDate = expirationDate;
        }
    }

    /**
     * Default constructor.
     */
    public OIDCExternalTokenAuthenticator()
    {
        for (int i = 0; i < this.locks.length; ++i) {
            this.locks[i] = new Object();
        }
    }

    /**
     * Get the token from the current request.
     * <p>
     * When no header name is configured, the token is read as specified by OAuth 2.1 (RFC 6750 §2.1): from the
     * {@code Authorization} header, with the {@code Bearer} scheme only (any other scheme, such as {@code Basic}, is
     * ignored). When a header name is configured (even {@code Authorization}), a gateway was explicitly set up to put
     * the token in it, so the token is accepted with or without the {@code Bearer} scheme.
     *
     * @param request the current request
     * @return the token found in the HTTP header, or {@code null} if there is none
     */
    public String getToken(HttpServletRequest request)
    {
        String configuredHeader = this.configuration.getExternalTokenHeader();
        String headerName = getHeaderName();

        String value = StringUtils.trimToNull(request.getHeader(headerName));
        if (value == null) {
            return null;
        }

        // Support an authorization scheme (as in "Authorization: Bearer <token>"), but ignore the ones which are not
        // for a token (for example "Authorization: Basic <credentials>")
        int index = value.indexOf(' ');
        if (index != -1) {
            if (!value.substring(0, index).equalsIgnoreCase(BEARER_SCHEME)) {
                this.logger.debug("Ignoring the HTTP header [{}] since its scheme is not [{}]", headerName,
                    BEARER_SCHEME);

                return null;
            }

            return StringUtils.trimToNull(value.substring(index + 1));
        }

        // The standard Authorization header requires an authentication scheme (RFC 9110 §11.6.2): only a header
        // configured for a gateway can contain the token alone
        if (configuredHeader == null) {
            this.logger.debug("Ignoring the HTTP header [{}] since it has no [{}] scheme", headerName,
                BEARER_SCHEME);

            return null;
        }

        return value;
    }

    private String getHeaderName()
    {
        String header = this.configuration.getExternalTokenHeader();

        return header != null ? header : OIDCClientConfiguration.DEFAULT_EXTERNALTOKEN_HEADER;
    }

    /**
     * Authenticate the user of the current request from the passed token.
     *
     * @param token the token found in the HTTP header
     * @param context the XWiki context
     * @return the authenticated user, or {@code null} when the token cannot be validated because of the configuration
     *     (or the JSON Web Key Set cannot be retrieved), or when the user is not allowed
     * @throws OIDCExternalTokenRejectedException when the token itself is rejected (invalid signature, expired,
     *     unexpected type, issuer or audience, unknown key)
     */
    public XWikiUser authenticate(String token, XWikiContext context) throws OIDCExternalTokenRejectedException
    {
        // The users are created in the main wiki: search them there too (or a request sent to a subwiki would not
        // find the existing account and would create another one), with the configuration of the main wiki (a subwiki
        // administrator must not control the settings applied to global users)
        String currentWiki = context.getWikiId();
        context.setWikiId(context.getMainXWiki());

        try {
            return authenticateInMainWiki(token);
        } finally {
            context.setWikiId(currentWiki);
        }
    }

    private XWikiUser authenticateInMainWiki(String token) throws OIDCExternalTokenRejectedException
    {
        // Create or update the user with the settings of the default client configuration, whatever the one selected
        // by the user (through the client configuration cookie, or the session): the sender of the token must not be
        // able to choose the user and group settings applied to it (forbidden groups, group mapping, etc.). The
        // selection is stored in an OIDC session that lives only in the execution context, so nothing is stored in the
        // HTTP session either.
        Map<String, Object> previousContextSession = this.configuration.getContextOIDCSession();
        Map<String, Object> contextSession = new HashMap<>();
        contextSession.put(OIDCClientConfiguration.DEFAULT_CLIENT_CONFIGURATION_PROPERTY,
            this.configuration.getDefaultOIDCProviderName());
        this.configuration.setContextOIDCSession(contextSession);

        try {
            return authenticateWithDefaultConfiguration(token);
        } finally {
            this.configuration.setContextOIDCSession(previousContextSession);
        }
    }

    private XWikiUser authenticateWithDefaultConfiguration(String token)
        throws OIDCExternalTokenRejectedException
    {
        JWTClaimsSet claims;
        try {
            claims = this.validator.validate(token);
        } catch (BadJOSEException | ParseException | RateLimitReachedException e) {
            // The token itself is rejected (or names an unknown key too often): anyone can send such a token, so don't
            // fill the log with it
            String cause = ExceptionUtils.getRootCauseMessage(e);
            this.logger.debug("Rejected the token found in the HTTP header [{}]: {}",
                getHeaderName(), cause);

            throw new OIDCExternalTokenRejectedException(cause, e);
        } catch (Exception e) {
            // The configuration is invalid or the JSON Web Key Set cannot be retrieved: tell it once
            logError("Failed to validate the token found in the HTTP header [{}]: {}", e);

            return null;
        }

        String key = claims.getIssuer() + '\n' + claims.getSubject();

        String name = getCachedUser(key);
        if (name == null) {
            // Make sure the same user is not created or updated by several requests at the same time
            synchronized (this.locks[Math.floorMod(key.hashCode(), this.locks.length)]) {
                name = getCachedUser(key);
                if (name == null) {
                    name = updateUser(key, claims);
                }
            }
        }

        return name != null ? new XWikiUser(name) : null;
    }

    private String getCachedUser(String key)
    {
        CachedUser user = this.cache.get(key);
        if (user != null) {
            if (user.expirationDate > System.currentTimeMillis()) {
                return user.name;
            }

            this.cache.remove(key);
        }

        return null;
    }

    private String updateUser(String key, JWTClaimsSet claims)
    {
        try {
            JWTClaimsSet userClaims = toUserClaims(claims);

            // The claims are both the ID token, where the user identity (issuer and subject) and groups are searched,
            // and the user information
            SimplePrincipal principal =
                this.users.updateUser(new IDTokenClaimsSet(userClaims), new UserInfo(userClaims));

            if (this.cache.size() >= CACHE_SIZE) {
                this.cache.clear();
            }
            this.cache.put(key, new CachedUser(principal.getName(),
                System.currentTimeMillis() + this.configuration.getUserInfoRefreshRate()));

            this.observation.notify(new UserAuthenticatedEvent(this.userResolver.resolve(principal.getName())), null);

            this.logger.debug("User [{}] authenticated from the token", principal);

            return principal.getName();
        } catch (Exception e) {
            // For example a user who is not allowed anymore (after being added to a forbidden group)
            this.logger.warn("Failed to authenticate the user from the token found in the HTTP header [{}]: {}",
                getHeaderName(), ExceptionUtils.getRootCauseMessage(e));
            this.logger.debug("Full stack trace: ", e);

            return null;
        }
    }

    private JWTClaimsSet toUserClaims(JWTClaimsSet claims) throws ParseException
    {
        Map<String, Object> json = claims.toJSONObject();

        // Associate the user with another issuer than the one of the token if configured (for example to keep using
        // the accounts created through another authentication)
        String userIssuer = this.configuration.getExternalTokenUserIssuer();
        if (userIssuer != null) {
            json.put(JWTClaimNames.ISSUER, userIssuer);
        }

        // The ID token claims set requires an issue date, which is optional in a JWT (the audience it also requires is
        // always there, since the validator requires the configured audience)
        json.putIfAbsent(JWTClaimNames.ISSUED_AT, System.currentTimeMillis() / 1000);

        return JWTClaimsSet.parse(json);
    }

    private void logError(String message, Exception e)
    {
        String cause = ExceptionUtils.getRootCauseMessage(e);

        // Log each error once as a warning, then at debug level, since it would be repeated on every request
        if (this.loggedErrors.size() >= CACHE_SIZE) {
            this.loggedErrors.clear();
        }
        if (this.loggedErrors.add(cause)) {
            this.logger.warn(message, getHeaderName(), cause);
        } else {
            this.logger.debug(message, getHeaderName(), cause);
        }
    }
}
