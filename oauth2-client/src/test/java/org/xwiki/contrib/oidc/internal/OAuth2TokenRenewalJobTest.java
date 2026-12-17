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
package org.xwiki.contrib.oidc.internal;

import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.oidc.OAuth2Exception;
import org.xwiki.contrib.oidc.OAuth2TokenStore;
import org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration;
import org.xwiki.job.DefaultRequest;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.ObjectReference;
import org.xwiki.observation.remote.RemoteObservationManagerConfiguration;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.RefreshToken;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Validate {@link OAuth2TokenRenewalJob}.
 * 
 * @version $Id$
 */
@ComponentTest
class OAuth2TokenRenewalJobTest
{
    private static final ObjectReference TOKEN_REFERENCE = new ObjectReference("XWiki.OAuth2TokenClass[0]",
        new DocumentReference("wiki", "XWiki", "XWikiPreferences"));

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private OAuth2TokenRenewalJob job;

    @MockComponent
    private OAuth2TokenStore tokenStore;

    @MockComponent
    private org.xwiki.contrib.oidc.auth.internal.OIDCClientConfiguration authConfig;

    @MockComponent
    private RemoteObservationManagerConfiguration remoteObservationConfiguration;

    private OIDCClientConfiguration configuration;

    private WireMockServer provider;

    @BeforeEach
    void beforeEach()
    {
        this.provider = new WireMockServer(options().dynamicPort());
        this.provider.start();

        this.configuration = mock(OIDCClientConfiguration.class);
        when(this.configuration.getConfigurationName()).thenReturn("configuration");
        when(this.configuration.getTokenEndpoint()).thenReturn(this.provider.baseUrl() + "/token");
        when(this.configuration.getClientId()).thenReturn("client");
        when(this.configuration.getClientSecret()).thenReturn("secret");
    }

    @AfterEach
    void afterEach()
    {
        this.provider.stop();
    }

    private NimbusOAuth2Token token(String accessToken, long lifetime)
    {
        return new NimbusOAuth2Token(this.configuration, TOKEN_REFERENCE, new BearerAccessToken(accessToken, lifetime,
            new Scope("read")), new RefreshToken("refresh-" + accessToken));
    }

    private void renew(NimbusOAuth2Token token) throws Exception
    {
        DefaultRequest request = new DefaultRequest();
        request.setProperty(OAuth2TokenRenewalJob.TOKEN_PROPERTY, token);
        this.job.initialize(request);

        this.job.runInternal();
    }

    private void acceptRenewal()
    {
        this.provider.stubFor(post("/token").willReturn(aResponse().withHeader("Content-Type", "application/json")
            .withBody("{\"access_token\":\"new\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"scope\":\"read\"}")));
    }

    private void refuseRenewal()
    {
        this.provider.stubFor(post("/token").willReturn(aResponse().withStatus(400)
            .withHeader("Content-Type", "application/json").withBody("{\"error\":\"invalid_grant\"}")));
    }

    @Test
    void renew() throws Exception
    {
        NimbusOAuth2Token token = token("old", 0);
        when(this.tokenStore.getToken(this.configuration)).thenReturn(token);
        acceptRenewal();

        renew(token);

        verify(this.tokenStore).saveToken(token);
        assertEquals("new", token.getAccessToken());
        // The provider did not send a new refresh token, so the previous one is kept
        assertEquals("refresh-old", token.getRefreshToken());
    }

    @Test
    void renewWithSaveFailure() throws Exception
    {
        NimbusOAuth2Token token = token("old", 0);
        when(this.tokenStore.getToken(this.configuration)).thenReturn(token);
        acceptRenewal();
        doThrow(OAuth2Exception.class).when(this.tokenStore).saveToken(token);

        assertThrows(OAuth2Exception.class, () -> renew(token));

        // The renewal succeeded, so the token must not be deleted
        verify(this.tokenStore, never()).deleteToken(any(NimbusOAuth2Token.class));
        assertEquals("new", token.getAccessToken());
        assertEquals("Failed to save renewed token [" + TOKEN_REFERENCE + "]", this.logCapture.getMessage(0));
    }

    @Test
    void renewalFailureBeforeRenewalByAnotherClusterMemberIsVisible() throws Exception
    {
        when(this.remoteObservationConfiguration.isEnabled()).thenReturn(true);

        NimbusOAuth2Token token = token("old", 0);
        NimbusOAuth2Token renewedToken = token("new", 3600);
        // The renewal by another cluster member becomes visible a bit after the failure
        AtomicInteger calls = new AtomicInteger();
        when(this.tokenStore.getToken(this.configuration))
            .then(invocation -> calls.incrementAndGet() < 4 ? token : renewedToken);
        refuseRenewal();

        renew(token);

        verify(this.tokenStore, never()).deleteToken(any(NimbusOAuth2Token.class));
    }

    @Test
    void renewalFailureOfExpiredTokenInCluster() throws Exception
    {
        when(this.remoteObservationConfiguration.isEnabled()).thenReturn(true);

        NimbusOAuth2Token token = token("old", 0);
        when(this.tokenStore.getToken(this.configuration)).thenReturn(token);
        refuseRenewal();

        long start = System.currentTimeMillis();
        assertThrows(OAuth2Exception.class, () -> renew(token));

        // Deleted only after giving the time to other cluster members to save their renewal
        assertTrue(System.currentTimeMillis() - start >= 2000);
        verify(this.tokenStore).deleteToken(token);
        assertEquals("Failed to renew token [" + TOKEN_REFERENCE + "]", this.logCapture.getMessage(0));
    }

    @Test
    void renewalFailureAfterRenewalByAnotherClusterMember() throws Exception
    {
        NimbusOAuth2Token token = token("old", 0);
        // The token is renewed by another cluster member while this one is trying to renew it
        when(this.tokenStore.getToken(this.configuration)).thenReturn(token, token("new", 3600));
        refuseRenewal();

        renew(token);

        verify(this.tokenStore, never()).deleteToken(any(NimbusOAuth2Token.class));
        verify(this.tokenStore, never()).saveToken(any());
    }

    @Test
    void renewalFailureOfExpiredToken() throws Exception
    {
        NimbusOAuth2Token token = token("old", 0);
        when(this.tokenStore.getToken(this.configuration)).thenReturn(token);
        refuseRenewal();

        assertThrows(OAuth2Exception.class, () -> renew(token));

        verify(this.tokenStore).deleteToken(token);
        assertEquals("Failed to renew token [" + TOKEN_REFERENCE + "]", this.logCapture.getMessage(0));
    }

    @Test
    void renewalFailureOfValidToken() throws Exception
    {
        NimbusOAuth2Token token = token("old", 60);
        when(this.tokenStore.getToken(this.configuration)).thenReturn(token);
        refuseRenewal();

        assertThrows(OAuth2Exception.class, () -> renew(token));

        verify(this.tokenStore, never()).deleteToken(any(NimbusOAuth2Token.class));
        assertEquals("Failed to renew token [" + TOKEN_REFERENCE + "]", this.logCapture.getMessage(0));
    }
}
