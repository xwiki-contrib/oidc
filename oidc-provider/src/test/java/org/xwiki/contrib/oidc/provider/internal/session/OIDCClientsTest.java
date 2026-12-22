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
package org.xwiki.contrib.oidc.provider.internal.session;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.oidc.provider.internal.OIDCProviderException;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import com.sun.net.httpserver.HttpServer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Validate {@link OIDCClients}.
 *
 * @version $Id$
 */
class OIDCClientsTest
{
    private final OIDCClients clients = new OIDCClients();

    private final List<String> requests = new CopyOnWriteArrayList<>();

    private HttpServer server;

    private int status = 200;

    private String contentType = "application/json";

    private String body = "";

    private ClientID clientID;

    private SignedJWT logoutToken;

    @BeforeEach
    void beforeEach() throws Exception
    {
        this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        this.server.createContext("/logout", exchange -> {
            this.requests.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] content = this.body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", this.contentType);
            exchange.sendResponseHeaders(this.status, content.length == 0 ? -1 : content.length);
            exchange.getResponseBody().write(content);
            exchange.close();
        });
        this.server.start();

        OIDCClientMetadata metadata = new OIDCClientMetadata();
        metadata.setBackChannelLogoutURI(URI.create("http://" + this.server.getAddress().getAddress().getHostAddress()
            + ':' + this.server.getAddress().getPort() + "/logout"));
        this.clientID = this.clients.addClient(metadata).getID();

        this.logoutToken =
            new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder().subject("subject").build());
        this.logoutToken.sign(new MACSigner(new byte[32]));
    }

    @AfterEach
    void afterEach()
    {
        this.server.stop(0);
    }

    private void assertLogoutFailure(String expectedMessage)
    {
        OIDCProviderException exception = assertThrows(OIDCProviderException.class,
            () -> this.clients.logout(this.clientID, this.logoutToken));
        assertEquals(expectedMessage, exception.getMessage());
    }

    @Test
    void logout() throws Exception
    {
        this.clients.logout(this.clientID, this.logoutToken);

        assertEquals(List.of("logout_token=" + this.logoutToken.serialize()), this.requests);

        // Some web frameworks replace an empty 200 response with a 204
        this.status = 204;
        this.clients.logout(this.clientID, this.logoutToken);

        assertEquals(2, this.requests.size());
    }

    @Test
    void logoutWithUnknownClient() throws Exception
    {
        this.clients.logout(new ClientID("unknown"), this.logoutToken);

        assertEquals(List.of(), this.requests);
    }

    @Test
    void logoutWhenRejectedWithStandardError()
    {
        this.status = 400;
        this.body = "{\"error\":\"invalid_request\",\"error_description\":\"Invalid logout token\"}";

        assertLogoutFailure("The client rejected the back-channel logout: [invalid_request] Invalid logout token "
            + "(HTTP status [400 Bad Request])");
    }

    @Test
    void logoutWhenRejectedWithoutStandardError()
    {
        this.status = 500;
        this.contentType = "text/plain";
        this.body = "Internal failure";

        assertLogoutFailure("The client rejected the back-channel logout: Internal failure "
            + "(HTTP status [500 Internal Server Error])");
    }
}
