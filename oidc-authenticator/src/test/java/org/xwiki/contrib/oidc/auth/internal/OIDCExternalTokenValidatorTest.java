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

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * Validate {@link OIDCExternalTokenValidator}.
 *
 * @version $Id$
 */
@ComponentTest
class OIDCExternalTokenValidatorTest
{
    private static final String ISSUER = "https://gateway.example.com";

    private static final String SUBJECT = "user1";

    private static final JOSEObjectType AT_JWT = new JOSEObjectType("at+jwt");

    private static final String UNSUPPORTED_PREFIX = "The algorithm [";

    private static final String UNSUPPORTED_SUFFIX = "] is not supported, the token must be signed with one of [RS256,"
        + " RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512]";

    @TempDir
    private File tmpDir;

    @MockComponent
    private OIDCClientConfiguration configuration;

    @InjectMockComponents
    private OIDCExternalTokenValidator validator;

    private RSAKey key;

    @BeforeEach
    void beforeEach() throws Exception
    {
        this.key = new RSAKeyGenerator(2048).keyID("key1").generate();

        File jwksFile = new File(this.tmpDir, "jwks.json");
        Files.write(jwksFile.toPath(),
            new JWKSet(this.key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8));

        when(this.configuration.getExternalTokenJWKSURI()).thenReturn(jwksFile.toURI().toString());
        when(this.configuration.getExternalTokenIssuer()).thenReturn(ISSUER);
        when(this.configuration.getExternalTokenAudience()).thenReturn(Collections.singletonList("xwiki"));
        when(this.configuration.getExternalTokenAlgorithms()).thenReturn(Collections.emptyList());
        when(this.configuration.getHTTPConnectTimeout()).thenReturn(1000);
        when(this.configuration.getHTTPReadTimeout()).thenReturn(1000);
    }

    private JWTClaimsSet.Builder claims()
    {
        return new JWTClaimsSet.Builder().issuer(ISSUER).subject(SUBJECT).audience("xwiki")
            .expirationTime(new Date(System.currentTimeMillis() + 60000)).claim("email", "user1@example.com");
    }

    private String sign(JWTClaimsSet claims, RSAKey signingKey, JOSEObjectType type) throws JOSEException
    {
        SignedJWT jwt = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.getKeyID()).type(type).build(), claims);
        jwt.sign(new RSASSASigner(signingKey));

        return jwt.serialize();
    }

    private String sign(JWTClaimsSet claims) throws JOSEException
    {
        return sign(claims, this.key, AT_JWT);
    }

    @Test
    void validate() throws Exception
    {
        when(this.configuration.getExternalTokenAudience()).thenReturn(Arrays.asList("other", "xwiki"));

        JWTClaimsSet claims = this.validator.validate(sign(claims().build()));

        assertEquals(ISSUER, claims.getIssuer());
        assertEquals(SUBJECT, claims.getSubject());
        assertEquals("user1@example.com", claims.getStringClaim("email"));
    }

    @Test
    void validateAccessTokenMediaType() throws Exception
    {
        JWTClaimsSet claims =
            this.validator.validate(sign(claims().build(), this.key, new JOSEObjectType("application/at+jwt")));

        assertEquals(SUBJECT, claims.getSubject());
    }

    @Test
    void validateGenericJWT() throws Exception
    {
        // For example an ID token
        String token = sign(claims().build(), this.key, JOSEObjectType.JWT);

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateUntypedJWT() throws Exception
    {
        String token = sign(claims().build(), this.key, null);

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateWithUnknownKey() throws Exception
    {
        RSAKey otherKey = new RSAKeyGenerator(2048).keyID("key1").generate();
        String token = sign(claims().build(), otherKey, AT_JWT);

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateWithUnexpectedIssuer() throws Exception
    {
        when(this.configuration.getExternalTokenIssuer()).thenReturn("https://other.example.com");

        String token = sign(claims().build());

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateWithUnexpectedAudience() throws Exception
    {
        when(this.configuration.getExternalTokenAudience()).thenReturn(Collections.singletonList("other"));

        String token = sign(claims().build());

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateExpired() throws Exception
    {
        String token = sign(claims().expirationTime(new Date(System.currentTimeMillis() - 600000)).build());

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateWithoutExpiration() throws Exception
    {
        String token = sign(claims().expirationTime(null).build());

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateWithoutSubject() throws Exception
    {
        String token = sign(claims().subject(null).build());

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateWithNotAcceptedAlgorithm() throws Exception
    {
        when(this.configuration.getExternalTokenAlgorithms()).thenReturn(Collections.singletonList("ES256"));

        String token = sign(claims().build());

        assertThrows(BadJOSEException.class, () -> this.validator.validate(token));
    }

    @Test
    void validateWithHMACAlgorithm() throws Exception
    {
        when(this.configuration.getExternalTokenAlgorithms()).thenReturn(Collections.singletonList("HS256"));

        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims().build());
        jwt.sign(new MACSigner(new byte[32]));
        String token = jwt.serialize();

        JOSEException exception = assertThrows(JOSEException.class, () -> this.validator.validate(token));
        assertEquals(UNSUPPORTED_PREFIX + "HS256" + UNSUPPORTED_SUFFIX, exception.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = { "EdDSA", "Ed25519", "Ed448", "ES256K", "none", "RS999", "rs256" })
    void validateWithUnsupportedAlgorithm(String algorithm) throws Exception
    {
        // A supported algorithm in the list doesn't hide an unsupported one
        when(this.configuration.getExternalTokenAlgorithms()).thenReturn(Arrays.asList("RS256", algorithm));

        String token = sign(claims().build());

        JOSEException exception = assertThrows(JOSEException.class, () -> this.validator.validate(token));
        assertEquals(UNSUPPORTED_PREFIX + algorithm + UNSUPPORTED_SUFFIX, exception.getMessage());
    }

    @Test
    void validateWithSupportedAlgorithms() throws Exception
    {
        when(this.configuration.getExternalTokenAlgorithms()).thenReturn(Arrays.asList(" ES256", "RS256 "));

        assertEquals(ISSUER, this.validator.validate(sign(claims().build())).getIssuer());
    }

    @Test
    void supportedAlgorithms()
    {
        // Every supported algorithm must be usable with the keys of a JSON Web Key Set
        assertTrue(OIDCExternalTokenValidator.SUPPORTED_ALGORITHMS.stream()
            .allMatch(a -> JWSAlgorithm.Family.RSA.contains(a) || JWSAlgorithm.Family.EC.contains(a)));
    }

    @Test
    void validateWithoutJWKSURI() throws Exception
    {
        when(this.configuration.getExternalTokenJWKSURI()).thenReturn(null);

        String token = sign(claims().build());

        JOSEException exception = assertThrows(JOSEException.class, () -> this.validator.validate(token));
        assertEquals("No JSON Web Key Set URI is configured (property [oidc.externalToken.jwksURI])",
            exception.getMessage());
    }

    @Test
    void validateWithoutIssuer() throws Exception
    {
        when(this.configuration.getExternalTokenIssuer()).thenReturn(null);

        String token = sign(claims().build());

        JOSEException exception = assertThrows(JOSEException.class, () -> this.validator.validate(token));
        assertEquals("No expected issuer is configured (property [oidc.externalToken.issuer])", exception.getMessage());
    }

    @Test
    void validateWithoutAudience() throws Exception
    {
        when(this.configuration.getExternalTokenAudience()).thenReturn(Collections.emptyList());

        String token = sign(claims().build());

        JOSEException exception = assertThrows(JOSEException.class, () -> this.validator.validate(token));
        assertEquals("No accepted audience is configured (property [oidc.externalToken.audience])",
            exception.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = { "http://keys.example.com/jwks.json", "http://localhost.example.com/jwks.json",
        "http://127.0.0.1.example.com/jwks.json", "ftp://keys.example.com/jwks.json" })
    void validateWithInsecureJWKSURI(String jwksURI) throws Exception
    {
        when(this.configuration.getExternalTokenJWKSURI()).thenReturn(jwksURI);

        String token = sign(claims().build());

        JOSEException exception = assertThrows(JOSEException.class, () -> this.validator.validate(token));
        assertEquals("The JSON Web Key Set URI [" + jwksURI + "] must use HTTPS (HTTP is only accepted for localhost)",
            exception.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = { "http://localhost:1/jwks.json", "http://LOCALHOST:1/jwks.json",
        "http://127.0.0.1:1/jwks.json", "http://[::1]:1/jwks.json" })
    void validateWithLocalHTTPJWKSURI(String jwksURI) throws Exception
    {
        when(this.configuration.getExternalTokenJWKSURI()).thenReturn(jwksURI);

        String token = sign(claims().build());

        // Accepted, then failing to retrieve the keys since nothing listens on that port
        KeySourceException exception = assertThrows(KeySourceException.class, () -> this.validator.validate(token));
        assertTrue(exception.getMessage().startsWith("Couldn't retrieve JWK set from URL"), exception.getMessage());
    }
}
