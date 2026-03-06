package com.example.login_service.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import com.example.login_service.model.User;

import javax.crypto.SecretKey;

import java.time.Duration;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/*
 * SECURITY STATUS: JWT ISSUANCE + VALIDATION UTILITY
 *
 * This service generates and validates JWTs used for authentication across microservices.
 * Tokens are signed with an HMAC secret (HS256) and validated by verifying signature and claims.
 *
 * Key security controls:
 *  - Secret key loaded from configuration (env/application properties), not hard-coded
 *  - Signature verification through jwt parser with signing key
 *  - Expiration (exp) enforced during validation
 *  - Subject (sub) used as the canonical identity (username)
 *  - Optional credential version claim (ver) to support token revocation patterns
 *
 * Primary risks / limitations:
 *  - Symmetric signing means every service that verifies tokens must have access to the same secret;
 *    secret distribution and rotation in Kubernetes must be handled carefully (K8s Secrets, RBAC).
 *  - Validation shown here checks username match + expiry, but does not enforce issuer/audience,
 *    which can matter in multi-environment deployments.
 *  - Role claims are embedded in the token; authorization decisions must still be enforced
 *    by each service, not by UI flags.
 *  - SameSite=None cookies enable cross-site requests; state-changing routes require CSRF defenses.
 */

@Service
public class JwtService {

    @Value("${jwt.secret}")
    private String secretkey; // Base64-encoded secret from application.properties/env

    /*
     * Builds the HMAC signing key from a Base64-encoded secret.
     *
     * Security notes:
     *  - Secret must have sufficient entropy and length for HS256.
     *  - In Kubernetes, store this value as a Secret and restrict access via RBAC.
     *  - Key rotation requires a strategy (dual keys, overlap window, or token invalidation).
     */
    private SecretKey getKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretkey);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    /*
     * Extracts the token subject, treated as the authenticated username.
     * The application relies on setSubject(...) during token creation.
     */
    public String extractUserName(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    /*
     * Generic claim extraction helper.
     * Security note: parsing includes signature validation via extractAllClaims().
     */
    private <T> T extractClaim(String token, Function<Claims, T> claimResolver) {
        final Claims claims = extractAllClaims(token);
        return claimResolver.apply(claims);
    }

    /*
     * Parses and validates JWT signature before exposing claim contents.
     * Any tampering or invalid signature triggers an exception in the parser.
     */
    private Claims extractAllClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(getKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    /*
     * Validates token against the resolved user identity.
     *
     * Security controls:
     *  - Confirms token subject matches UserDetails username
     *  - Confirms token not expired
     *
     * Limitation:
     *  - Does not check issuer (iss), audience (aud), or credential version claim (ver) here.
     *    Those checks can strengthen separation between environments and enable revocation.
     */
    public boolean validateToken(String token, UserDetails userDetails) {
        final String userName = extractUserName(token);
        return (userName != null
                && userName.equals(userDetails.getUsername())
                && !isTokenExpired(token));
    }

    /*
     * Expiration check enforces short-lived tokens.
     * Short lifetimes reduce replay window if a token leaks.
     */
    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    // ---------- Token creation ----------

    /*
     * Simple token generator for flows that only need (username, role).
     *
     * Security notes:
     *  - Role embedded as a claim ("role"); downstream services must validate and map this safely.
     *  - 30-hour lifetime increases exposure window if stolen; shorter durations are safer
     *    when refresh / re-login flows exist.
     */
    public String generateToken(String username, String role) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("role", role);
        long now = System.currentTimeMillis();

        return Jwts.builder()
                .setClaims(claims)
                .setSubject(username) // subject is the canonical identity
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + Duration.ofHours(30).toMillis()))
                .signWith(getKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    /*
     * Main token creator used after profile / credential updates.
     */
    public String createToken(User user) {
        long now = System.currentTimeMillis();
        Map<String, Object> claims = new HashMap<>();
        claims.put("usr", user.getUsername());
        claims.put("rol", "ROLE_" + user.getRole());
        claims.put("ver", user.getCredentialsVersion());

        return Jwts.builder()
                .setClaims(claims)
                .setSubject(user.getUsername())
                .setId(user.getId())
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + Duration.ofHours(12).toMillis()))
                .signWith(getKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    // ---------- Cookie ----------

    /*
     * Wraps the JWT in a hardened cookie for browser clients.
     *
     * Cookie flags:
     *  - HttpOnly: blocks JavaScript access (reduces XSS token theft)
     *  - Secure: sends cookie only over HTTPS (required with SameSite=None)
     *  - SameSite=None: allows cross-site requests (useful for SSO / gateway routing),
     *    but increases CSRF exposure if state-changing endpoints are not protected.
     *
     * Operational note (Kubernetes + Ingress):
     *  - Secure requires TLS at the edge; Ingress must terminate TLS correctly.
     *  - Domain and path scoping should match the public gateway routes to avoid cookie confusion.
     */
    public ResponseCookie cookieFor(String jwt) {
        return ResponseCookie.from("jwt", jwt)
                .httpOnly(true)
                .secure(true)
                .sameSite("None")
                .path("/")
                .maxAge(Duration.ofHours(12))
                .build();
    }
}
