package com.example.communities_service.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;

/**
 * JWT parsing service used by this microservice to validate and extract claims.
 *
 * This component does NOT generate tokens.
 * It only verifies signature integrity and reads trusted claims
 * from tokens issued by the authentication service.
 *
 * The secret must match the one used by the token issuer.
 */
@Component
public class JwtAuthService {

    @Value("${jwt.secret}")
    private String secret;

    /**
     * Controls how the secret is interpreted:
     *  - "base64" → decode before building HMAC key
     *  - "plain"  → use raw UTF-8 bytes
     *
     * This avoids common signature mismatches caused by encoding assumptions.
     */
    @Value("${jwt.secretEncoding:base64}")
    private String secretEncoding;

    @Value("${jwt.cookieName:jwt}")
    private String cookieName;

    /**
     * Builds the HMAC signing key used for signature verification.
     */
    private SecretKey key() {
        byte[] keyBytes = "plain".equalsIgnoreCase(secretEncoding)
                ? secret.getBytes(StandardCharsets.UTF_8)
                : Decoders.BASE64.decode(secret);

        return Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Parses and validates the JWT signature.
     *
     * If signature verification fails or token is malformed,
     * JJWT will throw an exception.
     *
     * Only after successful verification is the subject returned.
     */
    public String extractUsername(String token) {
        Claims claims = Jwts.parserBuilder()
                .setSigningKey(key())
                .build()
                .parseClaimsJws(token)
                .getBody();

        return claims.getSubject();
    }

    /**
     * Exposes the configured cookie name so filters can extract the token.
     */
    public String getCookieName() {
        return cookieName;
    }
}
