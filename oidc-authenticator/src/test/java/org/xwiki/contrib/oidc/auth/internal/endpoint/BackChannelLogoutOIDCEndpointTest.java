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
package org.xwiki.contrib.oidc.auth.internal.endpoint;

import java.net.URI;
import java.util.Date;

import org.junit.jupiter.api.Test;
import org.xwiki.contrib.oidc.auth.internal.session.BackChannelLogoutEvent;
import org.xwiki.contrib.oidc.provider.internal.util.EmptyResponse;
import org.xwiki.observation.ObservationManager;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.Response;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.JWTID;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.BackChannelLogoutRequest;
import com.nimbusds.openid.connect.sdk.claims.LogoutTokenClaimsSet;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;

/**
 * Validate {@link BackChannelLogoutOIDCEndpoint}.
 * 
 * @version $Id$
 */
@ComponentTest
class BackChannelLogoutOIDCEndpointTest
{
    @InjectMockComponents
    private BackChannelLogoutOIDCEndpoint endpoint;

    @MockComponent
    private ObservationManager observation;

    @Test
    void handleNotifiesAllClusterMembers() throws Exception
    {
        Subject subject = new Subject("subject");
        LogoutTokenClaimsSet claims = new LogoutTokenClaimsSet(new Issuer("https://issuer"), subject,
            new Audience("client").toSingleAudienceList(), new Date(), new JWTID(), null);
        RSAKey key = new RSAKeyGenerator(2048).generate();
        SignedJWT logoutToken = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256),
            new JWTClaimsSet.Builder(claims.toJWTClaimsSet()).expirationTime(new Date()).build());
        logoutToken.sign(new RSASSASigner(key));
        BackChannelLogoutRequest request =
            new BackChannelLogoutRequest(new URI("https://xwiki/oidc/authenticator/backchannel_logout"), logoutToken);

        Response response = this.endpoint.handle(request.toHTTPRequest(), null);

        assertSame(EmptyResponse.OK, response);
        // The sessions of the user are logged out by each cluster member when receiving this (serializable) event
        verify(this.observation).notify(argThat(event -> event instanceof BackChannelLogoutEvent
            && subject.getValue().equals(((BackChannelLogoutEvent) event).getSubject())), isNull());
    }
}
