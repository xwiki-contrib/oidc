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

import java.net.MalformedURLException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.text.ParseException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import javax.inject.Inject;
import javax.inject.Singleton;

import org.xwiki.component.annotation.Component;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimNames;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

/**
 * Validate the access token set in an HTTP header of the request by an authenticating gateway in front of XWiki. The
 * token must be a JWT access token (RFC 9068), signed with a private key whose public key is published in a JSON Web
 * Key Set (RFC 7517).
 *
 * @version $Id$
 * @since 2.32.0
 */
@Component(roles = OIDCExternalTokenValidator.class)
@Singleton
public class OIDCExternalTokenValidator
{
    /**
     * The algorithms accepted when none is configured: the asymmetric ones, since the verification keys come from a
     * public JSON Web Key Set, except the EdDSA ones, which are not supported.
     */
    static final Set<JWSAlgorithm> DEFAULT_ALGORITHMS = new LinkedHashSet<>(Arrays.asList(JWSAlgorithm.RS256,
        JWSAlgorithm.RS384, JWSAlgorithm.RS512, JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512,
        JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512));

    /**
     * The type of JWT access tokens (RFC 9068).
     */
    private static final JOSEObjectType AT_JWT = new JOSEObjectType("at+jwt");

    /**
     * The full media type of JWT access tokens (RFC 9068).
     */
    private static final JOSEObjectType APPLICATION_AT_JWT = new JOSEObjectType("application/at+jwt");

    private static final int JWKS_SIZE_LIMIT = 1024 * 1024;

    private static final String HTTPS = "https";

    private static final String HTTP = "http";

    private static final String FILE = "file";

    /**
     * Hosts which designate the local machine: "localhost", an IPv4 loopback address (127.0.0.0/8) or the IPv6 one.
     */
    private static final Pattern LOOPBACK_HOST =
        Pattern.compile("localhost|127(\\.\\d{1,3}){3}|\\[::1\\]|\\[0:0:0:0:0:0:0:1\\]", Pattern.CASE_INSENSITIVE);

    @Inject
    private OIDCClientConfiguration configuration;

    private final Map<String, JWKSource<SecurityContext>> jwkSources = new ConcurrentHashMap<>();

    /**
     * Verify the signature of the token and validate its claims.
     *
     * @param token the serialized JWT
     * @return the claims of the token
     * @throws ParseException when the token is not a valid JWT
     * @throws BadJOSEException when the token is rejected (invalid signature, unexpected issuer or audience, expired,
     *     etc.)
     * @throws JOSEException when failing to verify the token, when the JSON Web Key Set URI, the expected issuer or
     *     the accepted audience is not configured, or when the JSON Web Key Set URI is not HTTPS (or HTTP on localhost)
     *     or a file
     * @throws MalformedURLException when the configured JSON Web Key Set URI is invalid
     * @throws URISyntaxException when the configured JSON Web Key Set URI is invalid
     */
    public JWTClaimsSet validate(String token)
        throws ParseException, BadJOSEException, JOSEException, MalformedURLException, URISyntaxException
    {
        String jwksURI = this.configuration.getExternalTokenJWKSURI();
        if (jwksURI == null) {
            throw notConfigured("JSON Web Key Set URI", OIDCClientConfiguration.PROP_EXTERNALTOKEN_JWKSURI);
        }

        // The issuer and the audience are required: without them, any token signed with a key of the JSON Web Key Set
        // would be accepted, including the ones issued for other applications
        String issuer = this.configuration.getExternalTokenIssuer();
        if (issuer == null) {
            throw notConfigured("expected issuer", OIDCClientConfiguration.PROP_EXTERNALTOKEN_ISSUER);
        }
        List<String> audience = this.configuration.getExternalTokenAudience();
        if (audience == null || audience.isEmpty()) {
            throw notConfigured("accepted audience", OIDCClientConfiguration.PROP_EXTERNALTOKEN_AUDIENCE);
        }

        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

        // Only accept JWT access tokens, not ID tokens or other JWTs (RFC 9068, section 4)
        processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(AT_JWT, APPLICATION_AT_JWT));

        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(getAlgorithms(), getJWKSource(jwksURI)));

        processor.setJWTClaimsSetVerifier(createClaimsVerifier(issuer, audience));

        return processor.process(token, null);
    }

    private JOSEException notConfigured(String setting, String property)
    {
        return new JOSEException(String.format("No %s is configured (property [%s])", setting, property));
    }

    private Set<JWSAlgorithm> getAlgorithms() throws JOSEException
    {
        List<String> names = this.configuration.getExternalTokenAlgorithms();
        if (names == null || names.isEmpty()) {
            return DEFAULT_ALGORITHMS;
        }

        Set<JWSAlgorithm> algorithms = new LinkedHashSet<>();
        for (String name : names) {
            JWSAlgorithm algorithm = JWSAlgorithm.parse(name.trim());
            if (JWSAlgorithm.Family.HMAC_SHA.contains(algorithm)) {
                // An HMAC key is a shared secret, it cannot come from a public JSON Web Key Set
                throw new JOSEException("The HMAC algorithm [" + algorithm + "] is not supported, the token must be"
                    + " signed with an asymmetric algorithm");
            }
            if (JWSAlgorithm.Family.ED.contains(algorithm)) {
                // The key selector cannot use the Octet Key Pair keys of these algorithms (they cannot be converted to
                // a Java key), and their verifier needs an optional dependency (Tink): every token would be rejected
                throw new JOSEException(String.format("The EdDSA algorithm [%s] cannot be used to verify the token,"
                    + " it must be signed with an RSA or ECDSA algorithm", algorithm));
            }
            algorithms.add(algorithm);
        }

        return algorithms;
    }

    private JWKSource<SecurityContext> getJWKSource(String jwksURI)
        throws MalformedURLException, URISyntaxException, JOSEException
    {
        URL url = new URI(jwksURI).toURL();

        // Whoever can change the keys on their way can sign tokens for any user: only accept a protected channel (and
        // plain HTTP on the local machine, for tests)
        if (!isTrustedChannel(url)) {
            throw new JOSEException(String.format("The JSON Web Key Set URI [%s] must use HTTPS (HTTP is only accepted"
                + " for localhost)", jwksURI));
        }

        // The source caches the keys and refreshes them when a token is signed with an unknown key (key rotation)
        return this.jwkSources.computeIfAbsent(jwksURI,
            k -> JWKSourceBuilder.create(url, new DefaultResourceRetriever(this.configuration.getHTTPConnectTimeout(),
                this.configuration.getHTTPReadTimeout(), JWKS_SIZE_LIMIT)).build());
    }

    private boolean isTrustedChannel(URL url)
    {
        String protocol = url.getProtocol();
        if (HTTPS.equals(protocol) || FILE.equals(protocol)) {
            return true;
        }

        // The host is compared as written, without resolving it, since a name server could answer anything
        return HTTP.equals(protocol) && LOOPBACK_HOST.matcher(url.getHost()).matches();
    }

    private DefaultJWTClaimsVerifier<SecurityContext> createClaimsVerifier(String issuer, List<String> audience)
    {
        JWTClaimsSet exactMatchClaims = new JWTClaimsSet.Builder().issuer(issuer).build();

        // The expiration date is required to limit the impact of a leaked token, the subject and issuer to identify the
        // user
        Set<String> requiredClaims =
            new HashSet<>(Arrays.asList(JWTClaimNames.ISSUER, JWTClaimNames.SUBJECT, JWTClaimNames.EXPIRATION_TIME));

        return new DefaultJWTClaimsVerifier<>(new HashSet<>(audience), exactMatchClaims, requiredClaims, null);
    }
}
