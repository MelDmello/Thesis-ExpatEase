package com.example.communities_service.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.function.Function;

@Service
public class JwtService {

    @Value("${jwt.secret}")
    private String secret;

    @Value("${jwt.secretEncoding}") // base64 | plain
    private String secretEncoding;

    /**
     * Builds the HMAC key used to verify token signatures.
     *
     * Encoding matters: if one service treats the secret as base64 and another as plain text,
     * signatures will fail even when the string value looks identical.
     */
    private SecretKey getKey() {
        byte[] keyBytes = "plain".equalsIgnoreCase(secretEncoding)
                ? secret.getBytes(StandardCharsets.UTF_8)
                : Decoders.BASE64.decode(secret);

        return Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Central parser instance for verifying and parsing JWTs.
     *
     * parseClaimsJws(token) performs signature verification.
     * If verification fails (tampering, wrong key, malformed token), an exception is thrown.
     */
    private JwtParser parser() {
        return Jwts.parserBuilder().setSigningKey(getKey()).build();
    }

    /**
     * Returns claims only after successful signature verification.
     * This method forms the trust boundary for reading identity and roles.
     */
    public Claims extractAllClaims(String token) {
        return parser().parseClaimsJws(token).getBody();
    }

    /**
     * Generic claim extraction wrapper used to avoid repeating parsing logic.
     */
    public <T> T extractClaim(String token, Function<Claims, T> resolver) {
        return resolver.apply(extractAllClaims(token));
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    /**
     * Token validity check used by the HTTP filter.
     *
     * Note:
     * - Signature verification happens implicitly when claims are parsed.
     * - Expiration check happens here.
     * Any parsing/signature/format exception returns false.
     */
    public boolean isTokenValid(String token) {
        try {
            return extractExpiration(token).after(new Date());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Role extraction tolerant to different token shapes.
     *
     * Returning empty list keeps downstream authorization predictable:
     * if no role claim exists, the user gets no authorities.
     */
    @SuppressWarnings("unchecked")
    public List<String> extractRoles(String token) {
        try {
            Object roles = extractAllClaims(token).get("roles");
            if (roles instanceof List<?> list) return (List<String>) list;

            Object role = extractAllClaims(token).get("role");
            if (role instanceof String s && !s.isBlank()) return List.of(s);

        } catch (Exception ignored) {
            // Treat as "no roles" rather than throwing, so the filter can continue safely.
        }
        return Collections.emptyList();
    }
}
