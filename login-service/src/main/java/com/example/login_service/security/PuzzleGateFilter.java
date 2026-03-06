package com.example.login_service.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/*
 * SECURITY STATUS: SESSION-BASED "PUZZLE" GATE FILTER (ANTI-AUTOMATION / STEP-UP)
 *
 * This filter enforces a lightweight gate before allowing access to selected
 * authentication entry routes. The gate state is stored in the HTTP session.
 *
 * What this gate aims to do:
 *  - Slow down automated credential stuffing / scripted traffic
 *  - Force a human-check step before login attempts
 *  - Provide an extra hurdle before rendering login-related pages
 *
 * What this gate does NOT do:
 *  - It does not authenticate a user.
 *  - It does not provide authorization.
 *  - It does not replace rate limiting, lockouts, or anomaly detection.
 */

@Component
public class PuzzleGateFilter extends OncePerRequestFilter {

    // Session attribute marking that the gate has been passed for this browser session
    private static final String GATE_OK = "GATE_OK";

    // Short-lived one-time token store for optional "pass" parameter gating
    private final LoginPassTokenStore tokenStore;

    public PuzzleGateFilter(LoginPassTokenStore tokenStore) {
        this.tokenStore = tokenStore;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {

        String publicPath = publicRequestPath(req); // public URL as seen by client (/auth/..)
        String path = appPath(req);                 // internal app route after prefix stripping (/..)
        String method = req.getMethod();
      
        // 0) Always allow puzzle endpoints + static assets (avoid loops)
        if (isPuzzleEndpoint(publicPath, path) || isStaticAsset(path)) {
            chain.doFilter(req, res);
            return;
        }

        /*
         * Gate status is tracked per-session.
         * Security note: session state is weaker under horizontal scaling unless routing is sticky
         * or sessions are externalized.
         */
        HttpSession session = req.getSession(false);
        boolean gated = session != null && Boolean.TRUE.equals(session.getAttribute(GATE_OK));

        // 1) Gate ONLY the entry flow pages under /auth
        //    Example: /auth/homePage should trigger puzzle first when logged out
        boolean inAuthSpace = publicPath.equals("/auth") || publicPath.startsWith("/auth/");

        /*
         * Redirects una-gated users attempting to enter the auth namespace to the puzzle flow.
         * This reduces automated scanning of login-related pages.
         *
         * Risk:
         *  - Over-broad gating can break legitimate deep links if many routes fall under /auth.
         *  - Redirect loops can occur if forwarded headers are inconsistent.
         */
        if (inAuthSpace && !gated) {
            res.sendRedirect("/auth/puzzle");
            return;
        }

        // 2) If user posts credentials, require gate in this session
        boolean authPost = "POST".equals(method) && "/authenticate".equals(path);

        /*
         * Prevents direct POST attempts to the credential endpoint without completing the gate.
         * This blocks some automated login attempts that skip UI rendering.
         */
        if (authPost && !gated) {
            res.sendRedirect("/auth/puzzle");
            return;
        }

        // 3) If user requests login page (root or /login), require one-time pass token
        boolean loginGet = "GET".equals(method) && ("/".equals(path) || "/login".equals(path));

        /*
         * Extra gating mechanism:
         *  - Requires a one-time "pass" query token to mark the session as gated.
         *  - consume() enforces single use and a short TTL (in LoginPassTokenStore).
         *
         * Limitations:
         *  - Token store is in-memory (not shared across pods); multi-replica deployments need
         *    sticky sessions or shared storage (e.g., Redis).
         *  - Token is not bound to a user/session/IP; possession alone grants the gate.
         */
        if (loginGet && !gated) {
            HttpSession s = req.getSession(true);

            String token = req.getParameter("pass");
            if (!tokenStore.consume(token)) {
                // Redirect target depends on whether client routes under a public "/auth" prefix
                res.sendRedirect(inAuthSpace ? "/auth/puzzle" : "/puzzle");
                return;
            }

            // Mark session as having passed the gate
            s.setAttribute(GATE_OK, Boolean.TRUE);
        }

        chain.doFilter(req, res);
    }

    /*
     * Allowlist puzzle endpoints in both internal and public routing forms.
     * This prevents blocking the gate’s own challenge/verification pages.
     */
    private static boolean isPuzzleEndpoint(String publicPath, String path) {
        return path.startsWith("/puzzle")
                || path.startsWith("/auth/puzzle")
                || publicPath.startsWith("/puzzle")
                || publicPath.startsWith("/auth/puzzle");
    }

    /*
     * Allowlist static resources needed by login/puzzle pages.
     * Security note: keep protected controllers out of these prefixes.
     */
    private static boolean isStaticAsset(String path) {
        return "/favicon.ico".equals(path)
                || path.startsWith("/css/")
                || path.startsWith("/js/")
                || path.startsWith("/images/")
                || path.startsWith("/webjars/");
    }

    /*
     * Internal application route resolver.
     * Strips context path and X-Forwarded-Prefix so routing works behind Ingress prefixes.
     *
     * Example: "/auth/login" -> "/login"
     */
    private static String appPath(HttpServletRequest req) {
        String uri = req.getRequestURI();
        String ctx = req.getContextPath();
        String fwdPrefix = headerOrNull(req, "X-Forwarded-Prefix");

        if (ctx != null && !ctx.isBlank() && uri.startsWith(ctx)) {
            uri = uri.substring(ctx.length());
            if (uri.isBlank()) uri = "/";
        }

        if (fwdPrefix != null && !fwdPrefix.isBlank() && uri.startsWith(fwdPrefix)) {
            uri = uri.substring(fwdPrefix.length());
            if (uri.isBlank()) uri = "/";
        }

        return uri;
    }

    /*
     * Best-effort public path detection based on common reverse-proxy headers.
     * This helps keep redirect logic aligned with the URL structure that the browser sees.
     *
     * Trust boundary:
     *  - Forwarded headers should only be trusted from the Ingress/gateway.
     *  - Direct pod access should be blocked via NetworkPolicy/Service exposure rules.
     */
    private static String publicRequestPath(HttpServletRequest req) {
        String forwarded = headerOrNull(req, "X-Original-Uri");
        if (forwarded == null) forwarded = headerOrNull(req, "X-Forwarded-Uri");
        if (forwarded == null) forwarded = req.getRequestURI();

        int q = forwarded.indexOf('?');
        if (q >= 0) forwarded = forwarded.substring(0, q);

        return forwarded;
    }

    private static String headerOrNull(HttpServletRequest req, String name) {
        String v = req.getHeader(name);
        return (v == null || v.isBlank()) ? null : v.trim();
    }
}
