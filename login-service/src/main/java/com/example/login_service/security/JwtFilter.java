package com.example.login_service.security;

import io.jsonwebtoken.ExpiredJwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/*
 * SECURITY STATUS: JWT AUTHENTICATION FILTER (COOKIE-BASED)
 *
 * This filter authenticates requests by extracting a JWT from a browser cookie ("jwt").
 * When a valid token is present, it populates Spring SecurityContext with an Authentication
 * object so downstream controllers and authorization rules can run.
 *
 * Security controls implemented:
 *  - Token extraction from HttpOnly cookie (reduces token access from JavaScript)
 *  - Signature/claims validation via JwtService
 *  - User existence validation via CustomUserDetailsService
 *  - Clears SecurityContext and deletes cookie on invalid/expired tokens
 *
 * Security risks / design trade-offs:
 *  - Cookies are automatically attached by browsers; state-changing endpoints must be
 *    protected against CSRF when using cookie-authenticated JWTs.
 *  - This filter logs request paths and authentication state to stdout, which can leak
 *    sensitive operational detail in Kubernetes logs.
 *  - Authentication is skipped for static assets; protected resources must not be placed
 *    under skipped paths.
 *  - Expired token handling redirects to "/puzzle"; this behavior should remain consistent
 *    with the public routing model and avoid redirect loops.
 */

@Component
public class JwtFilter extends OncePerRequestFilter {

    @Autowired private JwtService jwtService;
    @Autowired private CustomUserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String uri = request.getRequestURI();
        String base = externalBase(request);

        System.out.println(">>> JwtFilter executing for path: " + uri);

        /*
         * Public-route bypass for puzzle endpoints.
         * Security note: bypass lists must remain narrow to avoid creating accidental unauthenticated
         * access to sensitive routes.
         */
        if (uri.startsWith("/puzzle") || uri.startsWith("/auth/puzzle")) {
            filterChain.doFilter(request, response);
            return;
        }

        /*
         * Static resource bypass.
         * Security note: ensure no protected controller endpoints share these prefixes.
         */
        if (shouldSkip(uri)) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = null;

        /*
         * JWT retrieval from cookies.
         * The design relies on cookie security flags being set at issuance time:
         *  - HttpOnly to reduce XSS token theft
         *  - Secure to restrict transmission to HTTPS
         *  - SameSite handling chosen elsewhere (affects CSRF exposure)
         */
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if ("jwt".equals(cookie.getName())) token = cookie.getValue();
            }
        }

        // No token: continue without authentication (authorization rules may block later)
        if (token == null || token.isBlank()) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            /*
             * Extract subject (username) from the token.
             * If malformed or empty, the cookie is cleared to prevent repeated failures.
             */
            String username = jwtService.extractUserName(token);

            if (username == null || username.isBlank()) {
                clearJwtCookie(response);
                filterChain.doFilter(request, response);
                return;
            }

            /*
             * Avoid overwriting an existing authenticated context.
             * This prevents redundant work and reduces the risk of inconsistent context state.
             */
            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                UserDetails userDetails;

                /*
                 * Lookup user details from the identity store.
                 * If the user no longer exists, invalidate the cookie and proceed unauthenticated.
                 */
                try {
                    userDetails = userDetailsService.loadUserByUsername(username);
                } catch (UsernameNotFoundException ex) {
                    SecurityContextHolder.clearContext();
                    clearJwtCookie(response);
                    filterChain.doFilter(request, response);
                    return;
                }

                /*
                 * Validate token against expected signature and claims.
                 * A robust validator typically checks:
                 *  - signature integrity
                 *  - expiration
                 *  - issuer/audience (if used)
                 *  - subject consistency
                 *  - token revocation strategy (e.g., credentialsVersion) if implemented
                 */
                boolean valid = jwtService.validateToken(token, userDetails);

                if (valid) {
                    /*
                     * Create an authenticated principal for downstream authorization.
                     * Authorities are taken from UserDetails, enabling @PreAuthorize and URL rules.
                     */
                    UsernamePasswordAuthenticationToken authToken =
                            new UsernamePasswordAuthenticationToken(
                                    userDetails, null, userDetails.getAuthorities());

                    authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                    SecurityContextHolder.getContext().setAuthentication(authToken);
                } else {
                    // Invalid token: clear authentication state and remove cookie
                    SecurityContextHolder.clearContext();
                    clearJwtCookie(response);
                }
            }

        } catch (ExpiredJwtException e) {
            /*
             * Expired token handling:
             *  - Clears context and cookie to prevent infinite expired-token reuse
             *  - Redirects to a public endpoint to restart authentication flow
             *
             * Routing note: externalBase uses forwarded prefix/context to stay compatible
             * with Ingress path rewriting in Kubernetes.
             */
            SecurityContextHolder.clearContext();
            clearJwtCookie(response);

            response.sendRedirect(base + "/puzzle");
            return;

        } catch (Exception e) {
            /*
             * Fail-closed behavior:
             *  - Any unexpected parsing/validation errors result in context clearing
             *    and cookie removal, preventing partial authentication state.
             */
            SecurityContextHolder.clearContext();
            clearJwtCookie(response);
        }

        // Logging note: avoid printing authenticated identities in shared cluster logs
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        System.out.println(">>> Final Authentication: " + (auth != null ? auth.getName() : "none"));

        filterChain.doFilter(request, response);
    }

    /*
     * Static resource allowlist.
     * Keep this list limited and aligned with actual static resource paths.
     */
    private boolean shouldSkip(String path) {
        return "/favicon.ico".equals(path)
                || "/sw.js".equals(path)
                || path.startsWith("/css/")
                || path.startsWith("/js/")
                || path.startsWith("/images/")
                || path.startsWith("/webjars/");
    }

    /*
     * Deletes the JWT cookie on the client by setting MaxAge=0.
     * Security note: SameSite is not set here; cookie deletion behavior depends on how
     * the cookie was originally issued (domain, SameSite settings).
     */
    private void clearJwtCookie(HttpServletResponse response) {
        Cookie cookie = new Cookie("jwt", "");
        cookie.setPath("/");
        cookie.setHttpOnly(true);
        cookie.setMaxAge(0);
        cookie.setSecure(true);
        response.addCookie(cookie);
    }

    /*
     * Computes a base path that respects reverse-proxy routing.
     *
     * Kubernetes ingress controllers often add X-Forwarded-Prefix when the app is hosted
     * behind a path segment. Using this avoids hard-coding redirects that break when
     * deployed behind Ingress.
     */
    private static String externalBase(HttpServletRequest req) {
        String ctx = req.getContextPath();
        String fwdPrefix = req.getHeader("X-Forwarded-Prefix");

        StringBuilder sb = new StringBuilder();
        if (fwdPrefix != null && !fwdPrefix.isBlank()) sb.append(trimTrailingSlash(fwdPrefix.trim()));
        if (ctx != null && !ctx.isBlank()) sb.append(trimTrailingSlash(ctx));

        return sb.toString();
    }

    private static String trimTrailingSlash(String p) {
        if (p.endsWith("/") && p.length() > 1) return p.substring(0, p.length() - 1);
        return p;
    }
}
