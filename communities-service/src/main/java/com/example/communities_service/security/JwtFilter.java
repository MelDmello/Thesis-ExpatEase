package com.example.communities_service.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Stateless authentication filter for validating JWT on each HTTP request.
 *
 * Responsibilities:
 *  - Extract JWT from HttpOnly cookie
 *  - Verify signature and expiration
 *  - Extract username + roles from token
 *  - Populate Spring SecurityContext
 *
 * If token validation fails, the request proceeds as anonymous,
 * and the invalid cookie is cleared to prevent repeated failures.
 */
@Component
public class JwtFilter extends OncePerRequestFilter {

    private static final String COOKIE_NAME = "jwt";

    @Autowired
    private JwtService jwtService;

    /**
     * Defines endpoints that bypass JWT processing.
     *
     * These include:
     *  - CORS preflight (OPTIONS)
     *  - Public resources
     *  - Static files
     *  - WebSocket handshake endpoint (handled separately)
     *
     * This prevents unnecessary JWT parsing and avoids interfering
     * with WebSocket handshake flow.
     */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        String method = request.getMethod();

        return "OPTIONS".equalsIgnoreCase(method)
                || path.startsWith("/public/")
                || path.startsWith("/actuator/")
                || path.startsWith("/ws")
                || "/favicon.ico".equals(path)
                || "/sw.js".equals(path)
                || path.startsWith("/css/")
                || path.startsWith("/js/")
                || path.startsWith("/images/");
    }

    /**
     * Core JWT validation logic executed once per request.
     *
     * Security flow:
     *  1. Extract token from cookie
     *  2. Validate signature + expiration
     *  3. Extract identity and roles
     *  4. Populate SecurityContext
     *
     * If validation fails at any step, authentication is not set
     * and the request continues as anonymous.
     */
    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain)
            throws ServletException, IOException {

        String token = extractCookie(request, COOKIE_NAME);
        if (token == null || token.isBlank()) {
            chain.doFilter(request, response);
            return;
        }

        // Avoid re-authenticating if already set in context
        if (SecurityContextHolder.getContext().getAuthentication() != null) {
            chain.doFilter(request, response);
            return;
        }

        try {
            // Signature + expiration validation
            if (!jwtService.isTokenValid(token)) {
                clearJwtCookie(response);
                chain.doFilter(request, response);
                return;
            }

            String username = jwtService.extractUsername(token);
            if (username == null || username.isBlank()) {
                clearJwtCookie(response);
                chain.doFilter(request, response);
                return;
            }

            // Extract roles embedded in JWT claims
            List<String> roles = jwtService.extractRoles(token);

            Set<SimpleGrantedAuthority> authorities = new HashSet<>();

            if (roles != null) {
                for (String r : roles) {
                    if (r == null || r.isBlank()) continue;

                    // Normalize to Spring Security ROLE_ convention
                    String role = r.startsWith("ROLE_")
                            ? r
                            : "ROLE_" + r.toUpperCase();

                    authorities.add(new SimpleGrantedAuthority(role));
                }
            }

            // Create authentication token without credentials (JWT already validated)
            UsernamePasswordAuthenticationToken auth =
                    new UsernamePasswordAuthenticationToken(username, null, authorities);

            auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

            SecurityContextHolder.getContext().setAuthentication(auth);

        } catch (Exception e) {
            /**
             * Any parsing, signature, or expiration error results in:
             *  - Clearing SecurityContext
             *  - Removing the invalid JWT cookie
             *
             * This prevents replay of corrupted or expired tokens.
             */
            SecurityContextHolder.clearContext();
            clearJwtCookie(response);
        }

        chain.doFilter(request, response);
    }

    /**
     * Extracts a cookie value by name.
     */
    private String extractCookie(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return null;

        for (Cookie c : cookies) {
            if (name.equals(c.getName())) return c.getValue();
        }
        return null;
    }

    /**
     * Clears the JWT cookie by setting maxAge=0.
     *
     * This ensures that expired or invalid tokens
     * are removed client-side.
     */
    private void clearJwtCookie(HttpServletResponse response) {
        Cookie cookie = new Cookie(COOKIE_NAME, "");
        cookie.setPath("/");
        cookie.setHttpOnly(true);
        cookie.setMaxAge(0);
        response.addCookie(cookie);
    }
}
