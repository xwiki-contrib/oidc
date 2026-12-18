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

import java.net.SocketTimeoutException;
import java.net.URI;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import javax.inject.Named;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.securityfilter.filter.SecurityRequestWrapper;
import org.securityfilter.realm.SimplePrincipal;
import org.xwiki.container.Container;
import org.xwiki.container.servlet.ServletSession;
import org.xwiki.contrib.oidc.OAuth2TokenStore;
import org.xwiki.contrib.oidc.auth.internal.OIDCClientConfiguration;
import org.xwiki.contrib.oidc.auth.internal.OIDCIdTokenValidator;
import org.xwiki.contrib.oidc.auth.internal.OIDCSilentReauthentication;
import org.xwiki.contrib.oidc.auth.internal.OIDCUserManager;
import org.xwiki.contrib.oidc.auth.internal.OIDCUserNotAllowedException;
import org.xwiki.contrib.oidc.auth.internal.session.ClientHttpSessions;
import org.xwiki.contrib.oidc.auth.internal.session.ClientProviders;
import org.xwiki.contrib.oidc.auth.store.OIDCClientConfigurationStore;
import org.xwiki.contrib.oidc.auth.store.OIDCClientsConfigurationStore;
import org.xwiki.contrib.oidc.provider.internal.OIDCManager;
import org.xwiki.contrib.oidc.provider.internal.OIDCResourceReference;
import org.xwiki.contrib.oidc.provider.internal.util.ContentResponse;
import org.xwiki.instance.InstanceIdManager;
import org.xwiki.observation.ObservationManager;
import org.xwiki.properties.ConverterManager;
import org.xwiki.test.LogLevel;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.user.UserReference;
import org.xwiki.user.UserReferenceResolver;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.GeneralException;
import com.nimbusds.oauth2.sdk.Response;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.openid.connect.sdk.claims.UserInfo;
import com.xpn.xwiki.test.MockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.InjectMockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.options;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Validate {@link CallbackOIDCEndpoint}.
 *
 * @version $Id$
 */
@OldcoreTest
@ComponentList({ OIDCClientConfiguration.class, OIDCIdTokenValidator.class, ClientProviders.class })
@ReferenceComponentList
class CallbackOIDCEndpointTest
{
    private static final String CLIENT_ID = "myclientid";

    private static final String SUBJECT = "subject";

    private static final String OTHER_SUBJECT = "othersubject";

    private static final String STATE = "mystate";

    private static final String OTHER_STATE = "otherstate";

    private static final String NONCE = "mynonce";

    private static final String OTHER_NONCE = "othernonce";

    private static final String KEY_ID = "mykeyid";

    private static final String OTHER_ISSUER = "http://otherissuer";

    private static final URI SUCCESS_URI = URI.create("http://xwiki/initialrequest");

    private static final URI OTHER_SUCCESS_URI = URI.create("http://xwiki/otherinitialrequest");

    private static final String AUTHENTICATION_CONFIGURATION = "authentication";

    private static final String OAUTH2_CONFIGURATION = "oauth2";

    private static final String AUTHENTICATION_ACCESS_TOKEN = "authenticationaccesstoken";

    private static final String AUTHENTICATION_REFRESH_TOKEN = "authenticationrefreshtoken";

    private static final String AUTHENTICATION_ID_TOKEN = "authenticationidtoken";

    @MockComponent
    private Container container;

    @MockComponent
    private OIDCManager oidc;

    @MockComponent
    private OIDCUserManager users;

    @MockComponent
    private ObservationManager observationManager;

    @MockComponent
    @Named("document")
    private UserReferenceResolver<String> userResolver;

    @MockComponent
    private ClientHttpSessions sessions;

    @MockComponent
    private ConverterManager converterManager;

    @MockComponent
    private InstanceIdManager instanceIdManager;

    @MockComponent
    private OIDCClientConfigurationStore oidcClientConfigurationStore;

    @MockComponent
    private OAuth2TokenStore tokenStore;

    @MockComponent
    OIDCClientsConfigurationStore clientsConfigurationStore;

    @MockComponent
    private OIDCSilentReauthentication silentReauthentication;

    @InjectMockComponents
    private CallbackOIDCEndpoint endpoint;

    @InjectMockComponents
    private OIDCClientConfiguration configuration;

    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    private HttpSession httpSession;

    private WireMockServer provider;

    private String issuer;

    private RSAKey jwk;

    @BeforeEach
    void beforeEach() throws Exception
    {
        this.jwk = new RSAKeyGenerator(2048).keyID(KEY_ID).generate();

        this.provider = startProvider();
        this.issuer = "http://localhost:" + this.provider.port();

        initializeSession();

        this.oldcore.getConfigurationSource().setProperty(OIDCClientConfiguration.PROP_PROVIDER, this.issuer);
        this.oldcore.getConfigurationSource().setProperty(OIDCClientConfiguration.PROP_CLIENTID, CLIENT_ID);

        when(this.oidcClientConfigurationStore.getOIDCClientConfigurationDocument("default")).thenReturn(null);
        when(this.userResolver.resolve(any())).thenReturn(mock(UserReference.class));
        when(this.users.updateUser(any())).thenReturn(new SimplePrincipal("XWiki.user"));
    }

    @AfterEach
    void afterEach()
    {
        this.provider.stop();
    }

    private void initializeSession()
    {
        HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);
        this.httpSession = mock(HttpSession.class);
        Map<String, Object> attributes = new ConcurrentHashMap<>();
        attributes.put(OIDCClientConfiguration.SESSION, new ConcurrentHashMap<>());
        when(this.httpSession.getAttribute(any())).then(invocation -> attributes.get(invocation.getArgument(0)));
        doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
            .when(this.httpSession).setAttribute(any(), any());
        when(httpServletRequest.getSession()).thenReturn(this.httpSession);
        when(httpServletRequest.getSession(true)).thenReturn(this.httpSession);
        ServletSession servletSession = new ServletSession(httpServletRequest);
        when(this.container.getSession()).thenReturn(servletSession);
    }

    /**
     * Start a provider exposing the discovery document and the JWK set used to sign the ID tokens.
     */
    private WireMockServer startProvider()
    {
        WireMockServer wireMockServer = new WireMockServer(options().dynamicPort());
        wireMockServer.start();

        String providerURL = "http://localhost:" + wireMockServer.port();

        JSONObject metadata = new JSONObject();
        metadata.put("issuer", providerURL);
        metadata.put("authorization_endpoint", providerURL + "/authorization");
        metadata.put("token_endpoint", providerURL + "/token");
        metadata.put("jwks_uri", providerURL + "/jwks");
        metadata.put("response_types_supported", new JSONArray(List.of("code", "token", "id_token")));
        metadata.put("subject_types_supported", new JSONArray(List.of("public")));
        metadata.put("id_token_signing_alg_values_supported", new JSONArray(List.of("RS256")));

        wireMockServer.stubFor(
            get(urlEqualTo("/.well-known/openid-configuration")).willReturn(okJson(metadata.toString())));
        wireMockServer
            .stubFor(get(urlEqualTo("/jwks")).willReturn(okJson(new JWKSet(this.jwk.toPublicJWK()).toString())));

        return wireMockServer;
    }

    /**
     * Make the provider token endpoint answer the passed ID token, as in a standard code flow.
     */
    private void stubTokenEndpoint(JWT idToken)
    {
        stubTokenEndpoint(idToken, 0);
    }

    private void stubTokenEndpoint(JWT idToken, int delay)
    {
        JSONObject tokens = new JSONObject();
        tokens.put("token_type", "Bearer");
        tokens.put("access_token", "myaccesstoken");
        tokens.put("id_token", idToken.serialize());

        this.provider
            .stubFor(post(urlEqualTo("/token")).willReturn(okJson(tokens.toString()).withFixedDelay(delay)));
    }

    private JWTClaimsSet.Builder claims()
    {
        long now = System.currentTimeMillis();

        return new JWTClaimsSet.Builder().issuer(this.issuer).subject(SUBJECT).audience(CLIENT_ID)
            .expirationTime(new Date(now + 3600000L)).issueTime(new Date(now)).claim("nonce", NONCE);
    }

    /**
     * @return an ID token signed with the key exposed by the provider JWK set
     */
    private JWT signedIDToken(JWTClaimsSet claims) throws JOSEException
    {
        return signedIDToken(claims, this.jwk);
    }

    private JWT signedIDToken(JWTClaimsSet claims, RSAKey key) throws JOSEException
    {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY_ID).build(), claims);
        jwt.sign(new RSASSASigner(key));

        return jwt;
    }

    /**
     * Simulate a call to the callback endpoint with the passed authorization response parameters.
     */
    private Response callback(String query) throws Exception
    {
        HTTPRequest httpRequest =
            new HTTPRequest(HTTPRequest.Method.GET, URI.create("http://xwiki/oidc/authenticator/callback?" + query));

        return this.endpoint.handle(httpRequest,
            new OIDCResourceReference(CallbackOIDCEndpoint.HINT, CallbackOIDCEndpoint.HINT, List.of()));
    }

    private Response callbackWithIDToken(JWT idToken) throws Exception
    {
        return callbackWithIDToken(STATE, idToken);
    }

    private Response callbackWithIDToken(String state, JWT idToken) throws Exception
    {
        // An access token is sent along with the ID token, as in a standard implicit flow
        return callback("state=" + state + "&token_type=Bearer&access_token=myaccesstoken&id_token="
            + idToken.serialize());
    }

    /**
     * Simulate what is stored in the session when an authorization is started.
     */
    private void startAuthorization(String state, String nonce, CodeVerifier codeVerifier, URI successURI)
    {
        startAuthorization(state, nonce, codeVerifier, successURI, false);
    }

    /**
     * Simulate what is stored in the session when a silent authentication ({@code prompt=none}) is started.
     */
    private void startSilentAuthorization()
    {
        startAuthorization(STATE, NONCE, new CodeVerifier(), SUCCESS_URI, true);
    }

    private void startAuthorization(String state, String nonce, CodeVerifier codeVerifier, URI successURI,
        boolean silent)
    {
        this.configuration.resetOIDCSession();
        this.configuration.setSessionState(state);
        this.configuration.setSessionNonce(nonce);
        this.configuration.setSessionCodeVerifier(codeVerifier);
        this.configuration.setSuccessRedirectURI(successURI);
        this.configuration.setSessionSilent(silent);
        this.configuration.savePendingAuthorization(state);
    }

    /**
     * Make sure a failed silent authentication sent the user back to the initial request, unauthenticated, without
     * anything left from the authentication in the session, and that no other silent authentication will be attempted.
     */
    private void assertSilentAuthenticationFailed(Response response)
    {
        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());
        assertNotAuthenticated();
        assertNull(this.configuration.getAccessToken());
        assertFalse(this.configuration.isSessionSilent());
        verify(this.silentReauthentication).forget();
        verify(this.silentReauthentication, never()).onLogin();
    }

    private void assertErrorResponse(int code, String description, Response response)
    {
        HTTPResponse httpResponse = response.toHTTPResponse();

        assertEquals(code, httpResponse.getStatusCode());
        assertEquals(description, httpResponse.getBody());
        assertNotAuthenticated();
    }

    /**
     * Make sure that no user ended up authenticated in the session.
     */
    private void assertNotAuthenticated()
    {
        verify(this.httpSession, never()).setAttribute(eq(SecurityRequestWrapper.PRINCIPAL_SESSION_KEY), any());
    }

    // Tests

    @Test
    void callbackWithoutOIDCSession() throws Exception
    {
        when(this.httpSession.getAttribute(OIDCClientConfiguration.SESSION)).thenReturn(null);

        assertErrorResponse(HTTPResponse.SC_BAD_REQUEST,
            "There is no OpenID Connection information in the current session (anymore?)",
            callback("code=mycode&state=" + STATE));
    }

    @Test
    void callbackWithoutStateInSession() throws Exception
    {
        assertErrorResponse(HTTPResponse.SC_BAD_REQUEST,
            "No state could be found in the current OpenID Connection session"
                + " which suggest it was lost or that this callback endpoint was called directly",
            callback("code=mycode&state=" + STATE));
    }

    @Test
    void callbackWithoutStateInResponse() throws Exception
    {
        this.configuration.setSessionState(STATE);

        assertErrorResponse(HTTPResponse.SC_BAD_REQUEST, "Invalid state: was expecting [" + STATE + "] and got nothing",
            callback("code=mycode"));
    }

    @Test
    void callbackWithWrongState() throws Exception
    {
        this.configuration.setSessionState(STATE);

        assertErrorResponse(HTTPResponse.SC_BAD_REQUEST,
            "Invalid state: was expecting [" + STATE + "] and got [wrongstate]",
            callback("code=mycode&state=wrongstate"));
    }

    /**
     * The RFC 9207 {@code iss} response parameter must match the issuer of the provider the request was sent to.
     */
    @Test
    void callbackWithWrongIssuer() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        assertErrorResponse(HTTPResponse.SC_BAD_REQUEST,
            "Invalid issuer: was expecting [" + this.issuer + "] and got [" + OTHER_ISSUER + "]",
            callback("state=" + STATE + "&iss=" + OTHER_ISSUER + "&token_type=Bearer&access_token=myaccesstoken"
                + "&id_token=" + signedIDToken(claims().build()).serialize()));
    }

    /**
     * When the provider endpoints are configured individually, there is no configured issuer to compare the RFC 9207
     * {@code iss} response parameter with, and the authentication must not be refused because of it. It's done with a
     * code flow since an ID token coming from the authorization endpoint cannot be trusted without the metadata of a
     * configured provider to validate its signature.
     */
    @Test
    void callbackWithIssuerAndWithoutConfiguredProvider() throws Exception
    {
        this.oldcore.getConfigurationSource().removeProperty(OIDCClientConfiguration.PROP_PROVIDER);
        this.oldcore.getConfigurationSource().setProperty(OIDCClientConfiguration.PROP_ENDPOINT_TOKEN,
            this.issuer + "/token");
        stubTokenEndpoint(signedIDToken(claims().build()));

        this.configuration.setSessionState(STATE);
        this.configuration.setSuccessRedirectURI(SUCCESS_URI);

        Response response = callback("code=mycode&state=" + STATE + "&iss=" + this.issuer);

        assertTrue(response.indicatesSuccess());
        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());

        verify(this.httpSession).setAttribute(eq(SecurityRequestWrapper.PRINCIPAL_SESSION_KEY), any());
    }

    /**
     * The signature of an ID token received from the authorization endpoint can only be verified with the metadata of a
     * configured provider, so it must be ignored when the provider endpoints are configured individually. Since there
     * is no authorization code to fallback on in an implicit flow response, no id token is left at all.
     */
    @Test
    void callbackWithIDTokenAndWithoutConfiguredProvider() throws Exception
    {
        this.oldcore.getConfigurationSource().removeProperty(OIDCClientConfiguration.PROP_PROVIDER);

        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        assertErrorResponse(HTTPResponse.SC_BAD_REQUEST, "No id token could be found",
            callbackWithIDToken(signedIDToken(claims().build())));
    }

    /**
     * In a hybrid flow, the ID token sent by the authorization endpoint is ignored when there is no configured provider
     * to validate its signature with, but the authentication still succeeds with the ID token returned by the token
     * endpoint, which is received through a direct call to the provider.
     */
    @Test
    void callbackWithIDTokenAndCodeAndWithoutConfiguredProvider() throws Exception
    {
        this.oldcore.getConfigurationSource().removeProperty(OIDCClientConfiguration.PROP_PROVIDER);
        this.oldcore.getConfigurationSource().setProperty(OIDCClientConfiguration.PROP_ENDPOINT_TOKEN,
            this.issuer + "/token");
        stubTokenEndpoint(signedIDToken(claims().build()));

        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);
        this.configuration.setSuccessRedirectURI(SUCCESS_URI);

        // Another subject than the one of the token endpoint id token, to identify which one is used
        JWT ignoredIDToken = signedIDToken(claims().subject(OTHER_SUBJECT).build());

        Response response = callback("code=mycode&state=" + STATE + "&id_token=" + ignoredIDToken.serialize());

        assertTrue(response.indicatesSuccess());
        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());

        verify(this.httpSession).setAttribute(eq(SecurityRequestWrapper.PRINCIPAL_SESSION_KEY), any());
        verify(this.sessions).onLogin(any(), eq(new Subject(SUBJECT)));
    }

    /**
     * An ID token received from the authorization endpoint can only be trusted if it's bound to the nonce generated for
     * the request, so it's ignored when the session does not contain any nonce. Since there is no authorization code to
     * fallback on in that response, no id token is left at all.
     */
    @Test
    void callbackWithIDTokenAndWithoutNonceInSession() throws Exception
    {
        this.configuration.setSessionState(STATE);

        assertErrorResponse(HTTPResponse.SC_BAD_REQUEST, "No id token could be found",
            callbackWithIDToken(signedIDToken(claims().build())));
    }

    /**
     * An unsigned ID token must never be accepted: this is what allows anyone knowing the endpoint to impersonate any
     * user by simply crafting the wanted claims.
     */
    @Test
    void callbackWithUnsignedIDToken() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        JWT idToken = new PlainJWT(claims().subject("Admin").build());

        GeneralException exception =
            assertThrows(GeneralException.class, () -> callbackWithIDToken(idToken));
        assertEquals("The OpenID Provider doesn't support null ID tokens", exception.getMessage());
        assertNotAuthenticated();
    }

    /**
     * An ID token signed with a key which is not the one exposed by the provider must be refused.
     */
    @Test
    void callbackWithWrongSignatureIDToken() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        // Same key id as the provider one, but a different key
        JWT idToken = signedIDToken(claims().build(), new RSAKeyGenerator(2048).keyID(KEY_ID).generate());

        BadJOSEException exception = assertThrows(BadJOSEException.class, () -> callbackWithIDToken(idToken));
        assertTrue(exception.getMessage().startsWith("Signed JWT rejected:"), exception.getMessage());
        assertNotAuthenticated();
    }

    /**
     * The issuer claim of the ID token is what decides which XWiki user is behind the subject, so it must match the
     * provider the request was sent to.
     */
    @Test
    void callbackWithWrongIssuerIDToken() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        JWT idToken = signedIDToken(claims().issuer(OTHER_ISSUER).build());

        BadJOSEException exception = assertThrows(BadJOSEException.class, () -> callbackWithIDToken(idToken));
        assertEquals("Unexpected JWT issuer: " + OTHER_ISSUER, exception.getMessage());
        assertNotAuthenticated();
    }

    /**
     * An ID token produced for another client must be refused.
     */
    @Test
    void callbackWithWrongAudienceIDToken() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        JWT idToken = signedIDToken(claims().audience("otherclientid").build());

        BadJOSEException exception = assertThrows(BadJOSEException.class, () -> callbackWithIDToken(idToken));
        assertEquals("Unexpected JWT audience: [otherclientid]", exception.getMessage());
        assertNotAuthenticated();
    }

    @Test
    void callbackWithExpiredIDToken() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        JWT idToken = signedIDToken(claims().expirationTime(new Date(System.currentTimeMillis() - 3600000L)).build());

        BadJOSEException exception = assertThrows(BadJOSEException.class, () -> callbackWithIDToken(idToken));
        assertEquals("Expired JWT", exception.getMessage());
        assertNotAuthenticated();
    }

    /**
     * An ID token bound to another nonce than the one of the current session must be refused, otherwise a valid ID
     * token obtained elsewhere could be replayed.
     */
    @Test
    void callbackWithWrongNonceIDToken() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);

        JWT idToken = signedIDToken(claims().claim("nonce", "othernonce").build());

        BadJOSEException exception = assertThrows(BadJOSEException.class, () -> callbackWithIDToken(idToken));
        assertEquals("Unexpected JWT nonce (nonce) claim: othernonce", exception.getMessage());
        assertNotAuthenticated();
    }

    @Test
    void callbackWithValidIDToken() throws Exception
    {
        this.configuration.setSessionState(STATE);
        this.configuration.setSessionNonce(NONCE);
        this.configuration.setSuccessRedirectURI(SUCCESS_URI);

        Response response = callbackWithIDToken(signedIDToken(claims().build()));

        assertTrue(response.indicatesSuccess());
        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());

        verify(this.httpSession).setAttribute(eq(SecurityRequestWrapper.PRINCIPAL_SESSION_KEY), any());
        verify(this.silentReauthentication).onLogin();
    }

    /**
     * When a silent authentication fails because the provider cannot authenticate the user without interaction, the
     * user goes back to the initial request, still unauthenticated, and no other silent authentication is attempted.
     */
    @Test
    void callbackWithLoginRequiredWhenSilent() throws Exception
    {
        startSilentAuthorization();

        assertSilentAuthenticationFailed(callback("error=login_required&state=" + STATE));
    }

    /**
     * Any error sent back by the provider for a silent authentication (a provider not supporting {@code prompt=none},
     * for example) must send the user back to the initial request instead of displaying an error.
     */
    @Test
    void callbackWithUnexpectedErrorWhenSilent() throws Exception
    {
        startSilentAuthorization();

        assertSilentAuthenticationFailed(callback("error=invalid_request&state=" + STATE));
        assertEquals("The provider refused to silently re-authenticate the user ([invalid_request] : null)",
            this.logCapture.getMessage(0));
    }

    /**
     * A failure after the provider accepted to silently authenticate the user must also send the user back to the
     * initial request.
     */
    @Test
    void callbackWithWrongIssuerWhenSilent() throws Exception
    {
        startSilentAuthorization();

        assertSilentAuthenticationFailed(callback("state=" + STATE + "&iss=" + OTHER_ISSUER
            + "&token_type=Bearer&access_token=myaccesstoken&id_token=" + signedIDToken(claims().build()).serialize()));
        assertEquals("Failed to silently re-authenticate the user, who stays unauthenticated: Invalid issuer: was"
            + " expecting [" + this.issuer + "] and got [" + OTHER_ISSUER + "]", this.logCapture.getMessage(0));
    }

    @Test
    void callbackWithExpiredIDTokenWhenSilent() throws Exception
    {
        startSilentAuthorization();

        JWT idToken = signedIDToken(claims().expirationTime(new Date(System.currentTimeMillis() - 3600000L)).build());

        assertSilentAuthenticationFailed(callbackWithIDToken(idToken));
        assertEquals("Failed to silently re-authenticate the user, who stays unauthenticated: BadJWTException: Expired"
            + " JWT", this.logCapture.getMessage(0));
    }

    @Test
    void callbackWithValidIDTokenWhenSilent() throws Exception
    {
        startSilentAuthorization();

        Response response = callbackWithIDToken(signedIDToken(claims().build()));

        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());
        verify(this.httpSession).setAttribute(eq(SecurityRequestWrapper.PRINCIPAL_SESSION_KEY), any());
        verify(this.silentReauthentication).onLogin();
        verify(this.silentReauthentication, never()).forget();
        assertFalse(this.configuration.isSessionSilent());
    }

    /**
     * A callback which matches no pending authorization after a successful silent authentication is not taken for a
     * silent one: it gets the error page instead of a redirect to the success URI of the old authentication.
     */
    @Test
    void callbackWithUnknownStateAfterSilentAuthentication() throws Exception
    {
        startSilentAuthorization();
        callbackWithIDToken(signedIDToken(claims().build()));

        HTTPResponse httpResponse = callback("code=mycode&state=unknownstate").toHTTPResponse();

        assertEquals(HTTPResponse.SC_BAD_REQUEST, httpResponse.getStatusCode());
        assertNull(httpResponse.getLocation());
        verify(this.silentReauthentication, never()).forget();
    }

    /**
     * A user refused by the client configuration during a silent authentication stays a guest on the requested page,
     * instead of getting the "not allowed" page meant for an interactive login.
     */
    @Test
    void callbackWithNotAllowedUserWhenSilent() throws Exception
    {
        when(this.users.updateUser(any(UserInfo.class)))
            .thenThrow(new OIDCUserNotAllowedException("The user is not allowed to authenticate"));

        startSilentAuthorization();

        assertSilentAuthenticationFailed(callbackWithIDToken(signedIDToken(claims().build())));
        verify(this.oidc, never()).executeTemplate(CallbackOIDCEndpoint.NOTALLOWED_TEMPLATE, HTTPResponse.SC_FORBIDDEN);
        assertEquals("Failed to silently re-authenticate the user, who stays unauthenticated: "
            + "OIDCUserNotAllowedException: The user is not allowed to authenticate", this.logCapture.getMessage(0));
    }

    /**
     * An interactive authentication is not concerned by the silent re-authentication.
     */
    @Test
    void callbackWithLoginRequired() throws Exception
    {
        startAuthorization(STATE, NONCE, new CodeVerifier(), SUCCESS_URI);

        Response response = callback("error=login_required&state=" + STATE);

        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());
        assertNotAuthenticated();
        verify(this.silentReauthentication, never()).forget();
    }

    @Test
    void callbackWithUnexpectedError() throws Exception
    {
        startAuthorization(STATE, NONCE, new CodeVerifier(), SUCCESS_URI);

        assertErrorResponse(HTTPResponse.SC_SERVER_ERROR, "Unexpected error [access_denied] : null",
            callback("error=access_denied&state=" + STATE));
        verify(this.silentReauthentication, never()).forget();
    }

    /**
     * A user refused by the client configuration gets a generic page instead of a technical error, and nothing is
     * kept from the authentication.
     */
    @Test
    void callbackWithNotAllowedUser() throws Exception
    {
        when(this.users.updateUser(any(UserInfo.class))).thenThrow(new OIDCUserNotAllowedException(
            "The user is not allowed to authenticate because it's not a member of the following groups: [group]"));
        Response notAllowedResponse =
            new ContentResponse(ContentResponse.CONTENTTYPE_HTML, "not allowed", HTTPResponse.SC_FORBIDDEN);
        when(this.oidc.executeTemplate(CallbackOIDCEndpoint.NOTALLOWED_TEMPLATE, HTTPResponse.SC_FORBIDDEN))
            .thenReturn(notAllowedResponse);

        startAuthorization(STATE, NONCE, new CodeVerifier(), SUCCESS_URI);

        Response response = callbackWithIDToken(signedIDToken(claims().build()));

        assertSame(notAllowedResponse, response);
        // The reason is only given to the administrator
        assertEquals("The user with subject [" + SUBJECT + "] from provider [" + this.issuer
            + "] is not allowed to log in: The user is not allowed to authenticate because it's not a member of the"
            + " following groups: [group]", this.logCapture.getMessage(0));
        assertNotAuthenticated();
        // The tokens of the refused user are not kept in the session
        assertNull(this.configuration.getAccessToken());
        assertNull(this.configuration.getIdToken());
    }

    /**
     * Several authentications can be started in parallel from the same session, typically when several browser tabs
     * are reloaded after the session expired. Each one must be validated against what was stored for it, whatever the
     * order in which they were started, and the ones answered after the user got authenticated just send the user back
     * to where they started.
     */
    @Test
    void callbackWithParallelAuthentications() throws Exception
    {
        startAuthorization(STATE, NONCE, new CodeVerifier(), SUCCESS_URI);
        startAuthorization(OTHER_STATE, OTHER_NONCE, new CodeVerifier(), OTHER_SUCCESS_URI);

        // The provider answers the first authentication first, with an ID token bound to the first nonce
        Response response = callbackWithIDToken(STATE, signedIDToken(claims().build()));

        assertTrue(response.indicatesSuccess());
        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());
        verify(this.httpSession).setAttribute(eq(SecurityRequestWrapper.PRINCIPAL_SESSION_KEY), any());

        response = callbackWithIDToken(OTHER_STATE, signedIDToken(claims().claim("nonce", OTHER_NONCE).build()));

        assertTrue(response.indicatesSuccess());
        assertEquals(OTHER_SUCCESS_URI, response.toHTTPResponse().getLocation());
        // The user is not authenticated again
        verify(this.users).updateUser(any());
        // The information associated with the first authentication is kept
        assertEquals("myaccesstoken", this.configuration.getAccessToken().getValue());

        // An authorization can only be completed once
        HTTPResponse httpResponse = callbackWithIDToken(STATE, signedIDToken(claims().build())).toHTTPResponse();
        assertEquals(HTTPResponse.SC_BAD_REQUEST, httpResponse.getStatusCode());
        assertEquals("No state could be found in the current OpenID Connection session"
            + " which suggest it was lost or that this callback endpoint was called directly", httpResponse.getBody());
    }

    /**
     * When the provider answers several parallel authentications at the same time (typically because the user is still
     * authenticated on the provider side), the callbacks must not mix their session information, and only the first
     * one needs to authenticate the user.
     */
    @Test
    void callbackWithConcurrentAuthentications() throws Exception
    {
        startAuthorization(STATE, NONCE, new CodeVerifier(), SUCCESS_URI);
        startAuthorization(OTHER_STATE, OTHER_NONCE, new CodeVerifier(), OTHER_SUCCESS_URI);

        // Answer slowly to make sure the two callbacks overlap if nothing prevents it
        stubTokenEndpoint(signedIDToken(claims().build()), 500);

        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<Response> response = executor.submit(() -> callback("code=mycode&state=" + STATE));
            Future<Response> otherResponse = executor.submit(() -> callback("code=othercode&state=" + OTHER_STATE));

            assertEquals(SUCCESS_URI, response.get().toHTTPResponse().getLocation());
            assertEquals(OTHER_SUCCESS_URI, otherResponse.get().toHTTPResponse().getLocation());
        } finally {
            executor.shutdownNow();
        }

        // Only the first callback needed to ask the provider and authenticate the user
        this.provider.verify(1, postRequestedFor(urlEqualTo("/token")));
        verify(this.users).updateUser(any());
    }

    /**
     * A provider which does not answer must not block the callback (and the other callbacks of the same session)
     * forever.
     */
    @Test
    void callbackWithTokenEndpointNotAnswering() throws Exception
    {
        this.oldcore.getConfigurationSource().setProperty(OIDCClientConfiguration.PROP_HTTP_READ_TIMEOUT, 100);
        stubTokenEndpoint(signedIDToken(claims().build()), 5000);

        startAuthorization(STATE, NONCE, new CodeVerifier(), SUCCESS_URI);

        assertThrows(SocketTimeoutException.class, () -> callback("code=mycode&state=" + STATE));
        assertNotAuthenticated();
    }

    /**
     * The code of an authentication started before another one must be exchanged with its own PKCE code verifier.
     */
    @Test
    void callbackWithParallelCodeAuthentications() throws Exception
    {
        CodeVerifier codeVerifier = new CodeVerifier();
        startAuthorization(STATE, NONCE, codeVerifier, SUCCESS_URI);
        startAuthorization(OTHER_STATE, OTHER_NONCE, new CodeVerifier(), OTHER_SUCCESS_URI);

        JSONObject tokens = new JSONObject();
        tokens.put("token_type", "Bearer");
        tokens.put("access_token", "myaccesstoken");
        tokens.put("id_token", signedIDToken(claims().build()).serialize());
        this.provider.stubFor(post(urlEqualTo("/token"))
            .withRequestBody(containing("code_verifier=" + codeVerifier.getValue()))
            .willReturn(okJson(tokens.toString())));

        Response response = callback("code=mycode&state=" + STATE);

        assertTrue(response.indicatesSuccess());
        assertEquals(SUCCESS_URI, response.toHTTPResponse().getLocation());
        verify(this.httpSession).setAttribute(eq(SecurityRequestWrapper.PRINCIPAL_SESSION_KEY), any());
    }

    /**
     * The OAuth2 authorization of a client configuration can be done by a user authenticated through OpenID Connect,
     * and must not lose the information of that authentication, stored in the same session.
     */
    @Test
    void callbackWithOAuth2AuthorizationWhenAuthenticated() throws Exception
    {
        Map<String, Object> oidcSession = authenticatedOIDCSession();

        // Simulate an OAuth2 authorization of another client configuration started from the same session
        Map<String, Object> authorization = new HashMap<>();
        authorization.put(OIDCClientConfiguration.PROP_STATE, STATE);
        authorization.put(OIDCClientConfiguration.DEFAULT_CLIENT_CONFIGURATION_PROPERTY, OAUTH2_CONFIGURATION);
        authorization.put(OIDCClientConfiguration.PROP_IS_USED_FOR_AUTHENTICATION, false);
        authorization.put(OIDCClientConfiguration.PROP_INITIAL_REQUEST, OTHER_SUCCESS_URI);
        Map<String, Map<String, Object>> pendingAuthorizations = new LinkedHashMap<>();
        pendingAuthorizations.put(STATE, authorization);
        oidcSession.put(OIDCClientConfiguration.PROP_SESSION_PENDING_AUTHORIZATIONS, pendingAuthorizations);

        stubTokenEndpoint(signedIDToken(claims().build()));

        Response response = callback("code=mycode&state=" + STATE);

        // The OAuth2 authorization went through
        assertTrue(response.indicatesSuccess());
        assertEquals(OTHER_SUCCESS_URI, response.toHTTPResponse().getLocation());
        this.provider.verify(postRequestedFor(urlEqualTo("/token")));

        // The authentication information is still in the session
        assertAuthenticatedOIDCSession(oidcSession);
        // The OAuth2 authorization did not authenticate anyone
        assertNotAuthenticated();
    }

    /**
     * An error of the OAuth2 authorization of a client configuration has nothing to do with the authentication.
     */
    @Test
    void callbackWithOAuth2AuthorizationError() throws Exception
    {
        Map<String, Object> oidcSession = authenticatedOIDCSession();

        Map<String, Object> authorization = new HashMap<>();
        authorization.put(OIDCClientConfiguration.PROP_STATE, STATE);
        authorization.put(OIDCClientConfiguration.DEFAULT_CLIENT_CONFIGURATION_PROPERTY, OAUTH2_CONFIGURATION);
        authorization.put(OIDCClientConfiguration.PROP_IS_USED_FOR_AUTHENTICATION, false);
        authorization.put(OIDCClientConfiguration.PROP_INITIAL_REQUEST, OTHER_SUCCESS_URI);
        Map<String, Map<String, Object>> pendingAuthorizations = new LinkedHashMap<>();
        pendingAuthorizations.put(STATE, authorization);
        oidcSession.put(OIDCClientConfiguration.PROP_SESSION_PENDING_AUTHORIZATIONS, pendingAuthorizations);

        Response response = callback("error=login_required&state=" + STATE);

        assertEquals(OTHER_SUCCESS_URI, response.toHTTPResponse().getLocation());
        assertAuthenticatedOIDCSession(oidcSession);
        verify(this.silentReauthentication, never()).forget();
    }

    /**
     * @return the OpenID Connect session of a user authenticated through OpenID Connect
     */
    private Map<String, Object> authenticatedOIDCSession()
    {
        Map<String, Object> oidcSession = this.configuration.getOIDCSession(true);
        oidcSession.put(OIDCClientConfiguration.DEFAULT_CLIENT_CONFIGURATION_PROPERTY, AUTHENTICATION_CONFIGURATION);
        oidcSession.put(OIDCClientConfiguration.PROP_SESSION_ACCESSTOKEN, AUTHENTICATION_ACCESS_TOKEN);
        oidcSession.put(OIDCClientConfiguration.PROP_SESSION_REFRESHTOKEN, AUTHENTICATION_REFRESH_TOKEN);
        oidcSession.put(OIDCClientConfiguration.PROP_SESSION_IDTOKEN_JWT, AUTHENTICATION_ID_TOKEN);

        return oidcSession;
    }

    private void assertAuthenticatedOIDCSession(Map<String, Object> oidcSession)
    {
        // The session used by the following requests is the HTTP one
        assertSame(oidcSession, this.configuration.getOIDCSession(false));

        assertEquals(AUTHENTICATION_CONFIGURATION,
            oidcSession.get(OIDCClientConfiguration.DEFAULT_CLIENT_CONFIGURATION_PROPERTY));
        assertEquals(AUTHENTICATION_ACCESS_TOKEN, oidcSession.get(OIDCClientConfiguration.PROP_SESSION_ACCESSTOKEN));
        assertEquals(AUTHENTICATION_REFRESH_TOKEN,
            oidcSession.get(OIDCClientConfiguration.PROP_SESSION_REFRESHTOKEN));
        assertEquals(AUTHENTICATION_ID_TOKEN, oidcSession.get(OIDCClientConfiguration.PROP_SESSION_IDTOKEN_JWT));
        assertNull(oidcSession.get(OIDCClientConfiguration.PROP_IS_USED_FOR_AUTHENTICATION));
        assertTrue(this.configuration.isAuthenticationConfiguration());
    }
}
