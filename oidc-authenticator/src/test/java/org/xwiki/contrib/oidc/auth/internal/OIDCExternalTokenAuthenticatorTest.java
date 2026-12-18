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

import java.util.Date;
import java.util.Map;

import javax.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.InOrder;
import org.securityfilter.realm.SimplePrincipal;
import org.xwiki.contrib.oidc.provider.internal.OIDCProviderException;
import org.xwiki.observation.ObservationManager;
import org.xwiki.security.authentication.UserAuthenticatedEvent;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.user.UserReference;
import org.xwiki.user.UserReferenceResolver;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.user.api.XWikiUser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Validate {@link OIDCExternalTokenAuthenticator}.
 *
 * @version $Id$
 */
@ComponentTest
class OIDCExternalTokenAuthenticatorTest
{
    private static final String HEADER = "X-Gateway-Token";

    private static final String AUTHORIZATION = "Authorization";

    private static final String ISSUER = "https://gateway.example.com";

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @MockComponent
    private OIDCClientConfiguration configuration;

    @MockComponent
    private OIDCExternalTokenValidator validator;

    @MockComponent
    private OIDCUserManager users;

    @MockComponent
    private ObservationManager observation;

    @MockComponent
    private UserReferenceResolver<String> userResolver;

    @InjectMockComponents
    private OIDCExternalTokenAuthenticator authenticator;

    private XWikiContext context;

    @BeforeEach
    void beforeEach()
    {
        this.context = mock(XWikiContext.class);
        when(this.context.getWikiId()).thenReturn("xwiki");
        when(this.context.getMainXWiki()).thenReturn("xwiki");

        when(this.configuration.getExternalTokenHeader()).thenReturn(HEADER);
        when(this.configuration.getUserInfoRefreshRate()).thenReturn(600000);
    }

    private void token(String subject) throws Exception
    {
        // The validator requires the audience, but an access token does not always have the issue date required in
        // an ID token
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(ISSUER).subject(subject).audience("xwiki")
            .expirationTime(new Date(System.currentTimeMillis() + 60000)).claim("email", subject + "@example.com")
            .build();
        when(this.validator.validate(subject + "-token")).thenReturn(claims);
    }

    private SimplePrincipal user(String subject) throws Exception
    {
        SimplePrincipal principal = new SimplePrincipal("xwiki:XWiki." + subject);
        when(this.users.updateUser(argThat(i -> i != null && subject.equals(i.getSubject().getValue())), any()))
            .thenReturn(principal);

        return principal;
    }

    private String getToken(String headerName, String headerValue)
    {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(headerName)).thenReturn(headerValue);

        return this.authenticator.getToken(request);
    }

    @Test
    void getTokenFromConfiguredHeader()
    {
        // A gateway was explicitly configured: the token can be set with or without a scheme
        assertEquals("token", getToken(HEADER, "Bearer token"));
        assertEquals("token", getToken(HEADER, "bearer  token "));
        assertEquals("token", getToken(HEADER, "token"));

        // Not a token
        assertNull(getToken(HEADER, "Basic dXNlcjpwYXNzd29yZA=="));
        assertNull(getToken(HEADER, " "));
        assertNull(getToken(HEADER, null));
    }

    @Test
    void getTokenFromConfiguredAuthorizationHeader()
    {
        when(this.configuration.getExternalTokenHeader()).thenReturn(AUTHORIZATION);

        // Configuring the Authorization header explicitly is a gateway integration too
        assertEquals("token", getToken(AUTHORIZATION, "Bearer token"));
        assertEquals("token", getToken(AUTHORIZATION, "token"));
        assertNull(getToken(AUTHORIZATION, "Basic dXNlcjpwYXNzd29yZA=="));
    }

    @Test
    void getTokenFromStandardAuthorizationHeader()
    {
        when(this.configuration.getExternalTokenHeader()).thenReturn(null);

        // No header configured: only the standard "Authorization: Bearer <token>" (RFC 6750 §2.1)
        assertEquals("token", getToken(AUTHORIZATION, "Bearer token"));
        assertEquals("token", getToken(AUTHORIZATION, "bearer  token "));

        // No scheme, or not a token
        assertNull(getToken(AUTHORIZATION, "token"));
        assertNull(getToken(AUTHORIZATION, "Basic dXNlcjpwYXNzd29yZA=="));
        assertNull(getToken(AUTHORIZATION, "Bearer "));
        assertNull(getToken(AUTHORIZATION, null));

        // Another header is not read
        assertNull(getToken(HEADER, "Bearer token"));
    }

    @Test
    void authenticateNewUser() throws Exception
    {
        token("user1");
        SimplePrincipal principal = user("user1");
        UserReference userReference = mock(UserReference.class);
        when(this.userResolver.resolve(principal.getName())).thenReturn(userReference);

        XWikiUser user = this.authenticator.authenticate("user1-token", this.context);

        assertEquals(principal.getName(), user.getFullName());
        verify(this.users).updateUser(argThat(i -> ISSUER.equals(i.getIssuer().getValue())
            && i.getAudience().get(0).getValue().equals("xwiki") && i.getIssueTime() != null),
            argThat(i -> "user1@example.com".equals(i.getEmailAddress())));
        verify(this.observation)
            .notify(argThat(e -> e instanceof UserAuthenticatedEvent
                && ((UserAuthenticatedEvent) e).getUserReference() == userReference), any());
    }

    @Test
    void authenticateWithDefaultClientConfiguration() throws Exception
    {
        // An OIDC session already set in the execution context (by another component)
        Map<String, Object> previousContextSession = Map.of();
        when(this.configuration.getContextOIDCSession()).thenReturn(previousContextSession);
        when(this.configuration.getDefaultOIDCProviderName()).thenReturn("default");
        token("user1");
        user("user1");

        this.authenticator.authenticate("user1-token", this.context);

        // The user is updated with the default client configuration, whatever the one selected by the user, and the
        // previous OIDC session is restored afterwards
        InOrder inOrder = inOrder(this.configuration, this.users);
        inOrder.verify(this.configuration).setContextOIDCSession(argThat(session -> session != previousContextSession
            && "default".equals(session.get(OIDCClientConfiguration.DEFAULT_CLIENT_CONFIGURATION_PROPERTY))));
        inOrder.verify(this.users).updateUser(any(), any());
        inOrder.verify(this.configuration).setContextOIDCSession(previousContextSession);
    }

    @Test
    void authenticateWithInvalidTokenRestoresContextSession() throws Exception
    {
        // No OIDC session set in the execution context before
        when(this.configuration.getContextOIDCSession()).thenReturn(null);
        when(this.validator.validate("forged")).thenThrow(new BadJWTException("Invalid signature"));

        assertThrows(OIDCExternalTokenRejectedException.class,
            () -> this.authenticator.authenticate("forged", this.context));

        verify(this.configuration).setContextOIDCSession(null);
    }

    @Test
    void authenticateWithUserIssuer() throws Exception
    {
        when(this.configuration.getExternalTokenUserIssuer()).thenReturn("https://idp.example.com");
        token("user1");
        user("user1");

        this.authenticator.authenticate("user1-token", this.context);

        // The user is associated with the configured issuer
        verify(this.users).updateUser(argThat(i -> "https://idp.example.com".equals(i.getIssuer().getValue())), any());
    }

    @Test
    void authenticateKnownUser() throws Exception
    {
        token("user1");
        SimplePrincipal principal = user("user1");

        this.authenticator.authenticate("user1-token", this.context);
        XWikiUser user = this.authenticator.authenticate("user1-token", this.context);

        // The user is not updated again before the refresh rate expires
        assertEquals(principal.getName(), user.getFullName());
        verify(this.users, times(1)).updateUser(any(), any());
        verify(this.observation, times(1)).notify(any(), any());
    }

    @Test
    void authenticateWhenRefreshIsNeeded() throws Exception
    {
        when(this.configuration.getUserInfoRefreshRate()).thenReturn(-1);
        token("user1");
        user("user1");

        this.authenticator.authenticate("user1-token", this.context);
        this.authenticator.authenticate("user1-token", this.context);

        verify(this.users, times(2)).updateUser(any(), any());
    }

    @Test
    void authenticateInSubwiki() throws Exception
    {
        token("user1");
        SimplePrincipal principal = user("user1");
        when(this.context.getWikiId()).thenReturn("subwiki");

        XWikiUser user = this.authenticator.authenticate("user1-token", this.context);

        assertEquals(principal.getName(), user.getFullName());

        // The global user is searched, created or updated in the main wiki, with the configuration of the main wiki,
        // then the wiki of the request is restored
        InOrder inOrder = inOrder(this.context, this.configuration, this.users);
        inOrder.verify(this.context).setWikiId("xwiki");
        inOrder.verify(this.configuration).getDefaultOIDCProviderName();
        inOrder.verify(this.users).updateUser(any(), any());
        inOrder.verify(this.context).setWikiId("subwiki");
    }

    @Test
    void authenticateInMainWikiThenSubwiki() throws Exception
    {
        token("user1");
        user("user1");

        this.authenticator.authenticate("user1-token", this.context);
        when(this.context.getWikiId()).thenReturn("subwiki");
        this.authenticator.authenticate("user1-token", this.context);

        // The user is the same global user whatever the wiki of the request
        verify(this.users).updateUser(any(), any());
    }

    @Test
    void authenticateRestoresWikiWhenTokenIsRejected() throws Exception
    {
        when(this.context.getWikiId()).thenReturn("subwiki");
        when(this.validator.validate("forged")).thenThrow(new BadJWTException("Invalid signature"));

        assertThrows(OIDCExternalTokenRejectedException.class,
            () -> this.authenticator.authenticate("forged", this.context));

        verify(this.context).setWikiId("subwiki");
    }

    @Test
    void authenticateSeveralUsers() throws Exception
    {
        token("user1");
        user("user1");
        token("user2");
        SimplePrincipal principal2 = user("user2");

        this.authenticator.authenticate("user1-token", this.context);
        XWikiUser user = this.authenticator.authenticate("user2-token", this.context);

        assertEquals(principal2.getName(), user.getFullName());
    }

    @Test
    void authenticateWithInvalidToken() throws Exception
    {
        when(this.validator.validate("forged")).thenThrow(new BadJWTException("Invalid signature"));

        // Logged at debug level only (not captured), since anyone can send an invalid token
        OIDCExternalTokenRejectedException exception = assertThrows(OIDCExternalTokenRejectedException.class,
            () -> this.authenticator.authenticate("forged", this.context));
        assertEquals("BadJWTException: Invalid signature", exception.getMessage());
        verify(this.users, never()).updateUser(any(), any());
    }

    @Test
    void authenticateWhenKeysAreRequestedTooOften() throws Exception
    {
        when(this.validator.validate("unknown-key")).thenThrow(new RateLimitReachedException());

        // Logged at debug level only (not captured)
        assertThrows(OIDCExternalTokenRejectedException.class,
            () -> this.authenticator.authenticate("unknown-key", this.context));
    }

    @Test
    void authenticateWithInvalidConfiguration() throws Exception
    {
        when(this.validator.validate("user1-token"))
            .thenThrow(new JOSEException("No expected issuer is configured (property [oidc.externalToken.issuer])"));

        assertNull(this.authenticator.authenticate("user1-token", this.context));
        assertNull(this.authenticator.authenticate("user1-token", this.context));

        // Logged once as a warning
        assertEquals(1, this.logCapture.size());
        assertEquals("Failed to validate the token found in the HTTP header [X-Gateway-Token]: JOSEException: "
            + "No expected issuer is configured (property [oidc.externalToken.issuer])", this.logCapture.getMessage(0));
    }

    @Test
    void authenticateWhenUserIsRejected() throws Exception
    {
        token("user1");
        when(this.users.updateUser(any(), any())).thenThrow(new OIDCProviderException("Not allowed to authenticate"));

        assertNull(this.authenticator.authenticate("user1-token", this.context));
        assertNull(this.authenticator.authenticate("user1-token", this.context));

        // A rejected user is not remembered
        verify(this.users, times(2)).updateUser(any(), any());
        verify(this.observation, never()).notify(any(), any());
        String message = "Failed to authenticate the user from the token found in the HTTP header [X-Gateway-Token]: "
            + "OIDCProviderException: Not allowed to authenticate";
        assertEquals(message, this.logCapture.getMessage(0));
        assertEquals(message, this.logCapture.getMessage(1));
    }
}
