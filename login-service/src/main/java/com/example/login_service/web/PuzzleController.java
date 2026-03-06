package com.example.login_service.web;

import com.example.login_service.security.LoginPassTokenStore;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/*
 * SECURITY STATUS: HUMAN-VERIFICATION "PUZZLE" CONTROLLER (TURNSTILE + ONE-TIME PASS)
 *
 * This controller provides a pre-login verification step intended to reduce automated traffic
 * (credential stuffing, scripted scanning, repeated login attempts).
 *
 * Flow summary:
 *  1) User requests /puzzle (or /auth/puzzle through gateway prefix)
 *  2) Client completes Cloudflare Turnstile and submits cf-turnstile-response
 *  3) Server verifies the response with the Turnstile verification endpoint
 *  4) On success, the server issues a short-lived, single-use "pass" token
 *  5) User is redirected to /login?pass=... so PuzzleGateFilter can unlock the session
 *
 * Security properties:
 *  - Server-side verification: a client cannot self-assert completion without contacting verifier
 *  - One-time pass token: reduces replay and prevents reusing a successful challenge indefinitely
 *  - Short TTL: limits token usefulness if leaked through referer logs, browser history, or interception
 */

@Controller
public class PuzzleController {

    private final TurnstileVerifier turnstile;
    private final LoginPassTokenStore tokenStore;

    public PuzzleController(TurnstileVerifier turnstile, LoginPassTokenStore tokenStore) {
        this.turnstile = turnstile;
        this.tokenStore = tokenStore;
    }

    @GetMapping({"/puzzle", "/auth/puzzle"})
    public String puzzle(Model model) {
        return "puzzle";
    }

    @GetMapping({"/auth", "/auth/"})
    public String authRoot() {
        return "redirect:/auth/puzzle";
    }

    /*
     * Verifies the Turnstile challenge and issues a one-time "pass" token.
     *
     * Security controls:
     *  - Rejects missing/blank cf-turnstile-response
     *  - Performs server-side verification using TurnstileVerifier
     *  - Uses client IP (from X-Forwarded-For) for verification context when available
     *
     * Failure handling:
     *  - Returns user to puzzle with a generic error message
     *  - Avoids exposing verifier exception details to the client
     */
    @PostMapping({"/puzzle/verify", "/auth/puzzle/verify"})
    public String verify(
            @RequestParam(value = "cf-turnstile-response", required = false) String cfToken,
            HttpServletRequest request,
            RedirectAttributes ra) {

        String base = externalBase(request);

        // Prevents empty submissions and avoids calling verifier unnecessarily
        if (cfToken == null || cfToken.isBlank()) {
            ra.addFlashAttribute("error", "Please complete the security check.");
            return "redirect:" + base + "/puzzle";
        }

        boolean ok;
        try {
            String ip = clientIp(request);
            ok = turnstile.verify(cfToken, ip);
        } catch (Exception ex) {
            // Avoid leaking internal verifier errors; treat as temporary failure
            ra.addFlashAttribute("error", "Verification service unavailable. Please try again.");
            return "redirect:" + base + "/puzzle";
        }

        // Failed verification: do not issue a pass token
        if (!ok) {
            ra.addFlashAttribute("error", "Verification failed. Please try again.");
            return "redirect:" + base + "/puzzle";
        }

        /*
         * Issues a short-lived one-time token.
         * This token is later consumed by PuzzleGateFilter to mark the session as gated.
         */
        String token = tokenStore.issue();
        String encoded = URLEncoder.encode(token, StandardCharsets.UTF_8);

        // Redirect back to login with a pass token under the correct public prefix
        return "redirect:" + base + "/login?pass=" + encoded;
    }

    /*
     * Extracts client IP with support for reverse proxies.
     *
     * Trust boundary:
     *  - X-Forwarded-For is only trustworthy if the service cannot be reached directly
     *    from outside the cluster (Ingress-only exposure + NetworkPolicy).
     */
    private static String clientIp(HttpServletRequest req) {
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            int comma = xff.indexOf(',');
            return comma > 0 ? xff.substring(0, comma).trim() : xff.trim();
        }
        return req.getRemoteAddr();
    }

    /*
     * Builds the external path prefix for redirects.
     *
     * Uses X-Forwarded-Prefix to stay compatible with Kubernetes ingress path routing
     * (e.g., public "/auth/..." routed to internal "/...").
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
