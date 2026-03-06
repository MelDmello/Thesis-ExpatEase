package com.example.login_service.security;

import org.springframework.stereotype.Component;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/*
 * SECURITY STATUS: IN-MEMORY ONE-TIME LOGIN PASS TOKEN STORE
 *
 * This component generates and validates short-lived, single-use tokens.
 * Intended use cases include:
 *  - Step-up authentication flows
 *  - Temporary verification challenges
 *  - Transitional login gating mechanisms
 *
 * Core security properties:
 *  - Tokens generated using SecureRandom (cryptographically strong PRNG)
 *  - URL-safe Base64 encoding (no padding, safe for query parameters)
 *  - Short validity window (60 seconds)
 *  - One-time usage (consume() removes token immediately)
 *
 * Architectural limitations:
 *  - In-memory storage (ConcurrentHashMap) means:
 *      * Tokens are lost on application restart
 *      * Tokens are not shared across replicas
 *      * Not suitable for horizontally scaled Kubernetes deployments
 *  - No rate limiting or issuance tracking (possible brute-force attempts)
 *  - No binding to user/session/IP; token alone grants validity
 *
 * For production-grade distributed systems:
 *  - Use Redis or another shared datastore
 *  - Bind tokens to a user identity and/or session
 *  - Apply rate limiting and monitoring
 *  - Consider replay detection and audit logging
 */

@Component
public class LoginPassTokenStore {

    // Token validity window (60 seconds)
    private static final long TTL_MS = 60_000;

    // Cryptographically secure random generator
    private final SecureRandom random = new SecureRandom();

    /*
     * Stores token -> expiration timestamp (epoch millis).
     * ConcurrentHashMap provides thread-safe access in a single JVM instance.
     */
    private final Map<String, Long> tokens = new ConcurrentHashMap<>();

    /*
     * Issues a new one-time token.
     *
     * Security notes:
     *  - 18 random bytes ≈ 144 bits of entropy before encoding
     *  - Encoded using URL-safe Base64 without padding
     *  - Expiration stored at issuance time
     */
    public String issue() {
        byte[] bytes = new byte[18];
        random.nextBytes(bytes);

        String token = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(bytes);

        tokens.put(token, System.currentTimeMillis() + TTL_MS);
        return token;
    }

    /*
     * Validates and consumes a token (single-use semantics).
     *
     * Security behavior:
     *  - Immediately removes the token from storage (prevents replay)
     *  - Checks expiration timestamp
     *  - Returns false if token missing, null, or expired
     *
     * This method is atomic in effect because remove() both checks existence
     * and prevents reuse.
     */
    public boolean consume(String token) {
        if (token == null) return false;

        Long exp = tokens.remove(token);
        return exp != null && exp >= System.currentTimeMillis();
    }

    /*
     * Optional cleanup method to remove expired entries.
     *
     * Not strictly required because consume() removes tokens,
     * but useful if issued tokens are never redeemed.
     *
     * In high-load systems, periodic scheduled cleanup would be preferred.
     */
    public void purgeExpired() {
        long now = System.currentTimeMillis();
        tokens.entrySet().removeIf(e -> e.getValue() < now);
    }
}
