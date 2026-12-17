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

import java.net.URI;
import java.util.Objects;
import java.util.concurrent.locks.Lock;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Singleton;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.oidc.OAuth2Exception;
import org.xwiki.contrib.oidc.OAuth2Token;
import org.xwiki.contrib.oidc.OAuth2TokenStore;
import org.xwiki.contrib.oidc.auth.internal.OIDCTokenRequestHelper;
import org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration;
import org.xwiki.job.AbstractJob;
import org.xwiki.job.DefaultJobStatus;
import org.xwiki.job.DefaultRequest;
import org.xwiki.observation.remote.RemoteObservationManagerConfiguration;

import com.google.common.util.concurrent.Striped;
import com.nimbusds.oauth2.sdk.AuthorizationGrant;
import com.nimbusds.oauth2.sdk.RefreshTokenGrant;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse;

/**
 * Job for renewing OAuth2 access tokens, using OAuth2 renew tokens.
 *
 * @version $Id$
 * @since 2.16.0
 */
@Component
@Singleton
@Named(OAuth2TokenRenewalJob.JOB_TYPE)
public class OAuth2TokenRenewalJob extends AbstractJob<DefaultRequest, DefaultJobStatus<DefaultRequest>>
{
    /**
     * The job type.
     */
    public static final String JOB_TYPE = "oauth2/tokenRenewal";

    /**
     * The name of the property used to get the token to renew.
     */
    public static final String TOKEN_PROPERTY = "token";

    /**
     * The maximum time to wait (in milliseconds) for another cluster member to save the token it renewed, before
     * deleting an expired token which failed to be renewed.
     */
    private static final long CLUSTER_RENEWAL_WAIT = 2000;

    /**
     * The interval (in milliseconds) between two checks of a renewal done by another cluster member.
     */
    private static final long CLUSTER_RENEWAL_CHECK_INTERVAL = 100;

    private final Striped<Lock> renewLock = Striped.lock(10);

    @Inject
    private org.xwiki.contrib.oidc.auth.internal.OIDCClientConfiguration authConfig;

    @Inject
    private OAuth2TokenStore tokenStore;

    @Inject
    private RemoteObservationManagerConfiguration remoteObservationConfiguration;

    @Override
    public String getType()
    {
        return JOB_TYPE;
    }

    @Override
    protected void runInternal() throws Exception
    {
        Object genericToken = request.getProperty(OAuth2TokenRenewalJob.TOKEN_PROPERTY);

        // Verify that the token is what we expect
        if (genericToken instanceof NimbusOAuth2Token) {
            NimbusOAuth2Token token = (NimbusOAuth2Token) genericToken;

            // Verify that the configuration works
            OIDCClientConfiguration configuration = token.getConfiguration();

            if (configuration != null && token.toRefreshToken() != null) {
                renewToken(configuration, token);
            } else if (configuration == null) {
                logger.error("Not renewing token [{}] as its configuration [{}] does not exist",
                    token.getReference(), token.getConfiguration());
            } else {
                logger.error("Not renewing token [{}] as no renew token exist", token.getReference());
            }
        } else {
            logger.error("Invalid token [{}] provided for renewal", genericToken);
        }
    }

    private void renewToken(OIDCClientConfiguration configuration, NimbusOAuth2Token token) throws Exception
    {
        // lock on the object reference
        Lock lock = renewLock.get(token.getReference());
        lock.lock();
        try {
            // Get again the token to ensure that we have the last token even if another thread did a renewal while
            // this one was waiting on this lock.
            OAuth2Token tokenFromStore = tokenStore.getToken(configuration);
            if (!(tokenFromStore instanceof NimbusOAuth2Token)) {
                return;
            }
            NimbusOAuth2Token nimbusTokenFromStore = (NimbusOAuth2Token) tokenFromStore;
            // In case multiple thread are waiting to renew the same token,
            // we need to avoid that the seconds thread renew also the token.
            if (nimbusTokenFromStore.toAccessToken().getLifetime() > 60 * 5) {
                return;
            }

            OIDCTokenResponse response;
            try {
                response = requestTokenFromRefreshToken(nimbusTokenFromStore, configuration);
            } catch (Exception e) {
                onRenewalFailure(configuration, nimbusTokenFromStore, e);

                return;
            }

            nimbusTokenFromStore.fromAccessToken(response.getTokens().getAccessToken());
            nimbusTokenFromStore.fromRefreshToken(response.getTokens().getRefreshToken());

            try {
                tokenStore.saveToken(nimbusTokenFromStore);
            } catch (Exception e) {
                // The renewal succeeded, so never delete the token
                logger.error("Failed to save renewed token [{}]", token.getReference(), e);

                throw new OAuth2Exception(String.format("Failed to save renewed token [%s] for configuration [%s]",
                    token.getReference(), configuration.getConfigurationName()), e);
            }
        } finally {
            lock.unlock();
        }
    }

    private void onRenewalFailure(OIDCClientConfiguration configuration, NimbusOAuth2Token token,
        Exception renewalException) throws Exception
    {
        String renewedAccessToken = token.getAccessToken();

        // With a provider which does not accept a refresh token used twice, the renewal of the same token by two
        // cluster members at the same time fails on one of them. Check if the token was renewed in the meantime, giving
        // the time to the other cluster member to save it, and to its document event to reach this member.
        OAuth2Token currentToken = tokenStore.getToken(configuration);
        if (isExpired(currentToken, renewedAccessToken) && this.remoteObservationConfiguration.isEnabled()) {
            long deadline = System.currentTimeMillis() + CLUSTER_RENEWAL_WAIT;
            while (isExpired(currentToken, renewedAccessToken) && System.currentTimeMillis() < deadline) {
                Thread.sleep(CLUSTER_RENEWAL_CHECK_INTERVAL);

                currentToken = tokenStore.getToken(configuration);
            }
        }

        if (currentToken != null && !Objects.equals(currentToken.getAccessToken(), renewedAccessToken)) {
            logger.debug("Failed to renew token [{}] but it was renewed in the meantime", token.getReference(),
                renewalException);

            return;
        }

        logger.error("Failed to renew token [{}]", token.getReference(), renewalException);

        // In case the renewal fails, we need to check if the access token currently stored is still valid.
        // If it is not, then we can clean it up.
        if (isExpired(currentToken, renewedAccessToken)) {
            tokenStore.deleteToken(currentToken);
        }

        throw new OAuth2Exception(String.format("Failed to renew token [%s] for configuration [%s]",
            token.getReference(), configuration.getConfigurationName()));
    }

    /**
     * @return true if the passed token is still the token which failed to be renewed, and it's expired
     */
    private boolean isExpired(OAuth2Token currentToken, String renewedAccessToken) throws OAuth2Exception
    {
        return currentToken instanceof NimbusOAuth2Token
            && Objects.equals(currentToken.getAccessToken(), renewedAccessToken)
            && ((NimbusOAuth2Token) currentToken).toAccessToken().getLifetime() <= 0;
    }

    private OIDCTokenResponse requestTokenFromRefreshToken(NimbusOAuth2Token token,
        org.xwiki.contrib.oidc.auth.store.OIDCClientConfiguration storedConfiguration)
        throws Exception
    {
        RefreshToken refreshToken = token.toRefreshToken();
        URI tokenEndpointURI = new URI(storedConfiguration.getTokenEndpoint());

        if (refreshToken != null) {
            AuthorizationGrant refreshTokenGrant = new RefreshTokenGrant(refreshToken);

            ClientAuthentication authentication = OIDCTokenRequestHelper.getClientAuthentication(
                authConfig.toClientAuthenticationMethod(storedConfiguration.getTokenEndpointAuthMethod()),
                new ClientID(storedConfiguration.getClientId()),
                new Secret(storedConfiguration.getClientSecret()));

            TokenRequest tokenRequest =
                new TokenRequest(tokenEndpointURI, authentication, refreshTokenGrant, null);

            return OIDCTokenRequestHelper.requestTokenHTTP(tokenRequest, null);
        }

        return null;
    }
}
