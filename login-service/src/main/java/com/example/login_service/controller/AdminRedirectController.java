package com.example.login_service.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;

/*
 * SECURITY NOTE: ADMIN PATH REDIRECT ONLY
 *
 * This controller performs a server-side redirect for any "/admin/**" request
 * to the authenticated namespace under "/auth/admin/**".
 *
 * Security intent:
 *  - Ensures admin URLs are routed through the login-service security layer
 *    (filters, session/JWT cookie handling, CSRF, etc.) before reaching admin features.
 *
 * Security boundary:
 *  - This redirect does NOT enforce authorization by itself.
 *  - Access control must still be enforced by Spring Security configuration
 *    (e.g., requiring ROLE_ADMIN for "/auth/admin/**") and/or by the admin-service.
 *
 * Open-redirect consideration:
 *  - The redirect target is constructed only from the server-side request URI
 *    and query string, not from a user-provided absolute URL parameter.
 *  - This avoids classic "open redirect to external domain" patterns, but
 *    server-side canonicalization should still prevent path confusion.
 */

@Controller
public class AdminRedirectController {

    @RequestMapping("/admin/**")
    public String redirectAdminToAuth(HttpServletRequest req) {
        String uri = req.getRequestURI();     // /admin/manage
        String qs = req.getQueryString();
        String target = "/auth" + uri + (qs != null ? "?" + qs : "");
        return "redirect:" + target;
    }
}
