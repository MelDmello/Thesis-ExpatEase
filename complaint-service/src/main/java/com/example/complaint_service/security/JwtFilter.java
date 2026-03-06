package com.example.complaint_service.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import io.jsonwebtoken.Claims;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;
import java.util.List;

/**
 * JWT authentication filter for the complaint service.
 *
 * Flow:
 * - read token from HttpOnly cookie "jwt"
 * - validate signature + expiry
 * - extract subject (username) and role claim
 * - populate Spring SecurityContext for downstream controllers/templates
 */
@Component
public class JwtFilter extends OncePerRequestFilter {

    private static final String COOKIE_NAME = "jwt";

    @Autowired
    private JwtService jwtService;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        String method = request.getMethod();

        // Skip preflight + static assets to avoid noise and keep latency down.
        return "OPTIONS".equalsIgnoreCase(method)
                || path.startsWith("/public/")
                || path.startsWith("/actuator/")
                || "/favicon.ico".equals(path)
                || "/sw.js".equals(path)
                || path.startsWith("/css/")
                || path.startsWith("/js/")
                || path.startsWith("/images/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String token = extractCookie(request, COOKIE_NAME);

        // No cookie -> continue unauthenticated; SecurityConfig decides access.
        if (token == null || token.isBlank()) {
            filterChain.doFilter(request, response);
            return;
        }

        // Already authenticated in the context -> skip rebuilding.
        if (SecurityContextHolder.getContext().getAuthentication() != null) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            // Reject expired/invalid tokens; clear cookie to reduce retry loops.
            if (!jwtService.isTokenValid(token)) {
                clearJwtCookie(response);
                filterChain.doFilter(request, response);
                return;
            }

            String username = jwtService.extractUsername(token);
            if (username == null || username.isBlank()) {
                clearJwtCookie(response);
                filterChain.doFilter(request, response);
                return;
            }

            // role claim may come as "ADMIN" or "ROLE_ADMIN" depending on issuer
            Claims claims = jwtService.extractAllClaims(token);
            String roleRaw = claims.get("role", String.class);

            List<SimpleGrantedAuthority> authorities;
            if (roleRaw != null && !roleRaw.isBlank()) {
                String role = roleRaw.startsWith("ROLE_") ? roleRaw : "ROLE_" + roleRaw.toUpperCase();
                authorities = List.of(new SimpleGrantedAuthority(role));
            } else {
                authorities = Collections.emptyList();
            }

            UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(username, null, authorities);
            authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(authToken);

            // Swap to a logger if you want structured logs.
            System.out.println("Complaint JwtFilter: authenticated username=" + username + ", role=" + roleRaw);

        } catch (Exception e) {
            // Any parsing/crypto error -> drop context and remove cookie.
            SecurityContextHolder.clearContext();
            clearJwtCookie(response);
            System.out.println("Complaint JwtFilter JWT error: " + e.getMessage());
        }

        filterChain.doFilter(request, response);
    }

    /**
     * Pull a named cookie value from the request.
     * Returns null when missing.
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
     * Force the browser to drop the JWT cookie.
     * Path "/" matches the cookie used by the gateway.
     */
    private void clearJwtCookie(HttpServletResponse response) {
        Cookie cookie = new Cookie(COOKIE_NAME, "");
        cookie.setPath("/");
        cookie.setHttpOnly(true);
        cookie.setMaxAge(0);
        response.addCookie(cookie);
    }
}
