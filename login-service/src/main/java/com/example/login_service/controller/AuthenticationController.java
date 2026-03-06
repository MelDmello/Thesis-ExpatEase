package com.example.login_service.controller;

import java.security.Principal;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import jakarta.servlet.http.HttpSession;

/*
 * SECURITY NOTE: AUTH UI CONTROLLER
 *
 * This controller renders authentication-facing UI pages and a protected home page.
 *
 * Key assumptions:
 *  - Authentication is handled by Spring Security prior to invoking "/homePage".
 *  - Principal represents the authenticated identity established by the security filter chain.
 *
 * Role handling:
 *  - Role flags are derived from GrantedAuthority and exposed to the view as booleans.
 *  - This should be treated as UI logic only (e.g., show/hide links).
 *  - Authorization must not rely on these flags; endpoint protection must be enforced
 *    by Spring Security rules and/or backend services.
 *
 * Session usage risk:
 *  - The session attributes "fromHomePage" and "GATE_OK" act like a navigation gate.
 *  - Session-based gates must not replace authentication/authorization checks because
 *    sessions can be replayed or misused if fixation/hijacking occurs.
 *  - If retained, session fixation protection and secure cookie settings should be enabled
 *    (HttpOnly, Secure, SameSite) and the application should avoid treating "GATE_OK"
 *    as an authorization decision.
 */

@Controller
public class AuthenticationController {

    @GetMapping({"/login", "/auth/login"})
    public String loginPage() {
        return "login";
    }

    @GetMapping({"/register", "/auth/register"})
    public String registerPage() {
        return "register";
    }

    @GetMapping({"/homePage", "/auth/homePage"})
    public String homePage(Model model, Principal principal, HttpSession session) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        boolean isAdmin = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(role -> role.equals("ROLE_ADMIN"));

        boolean isModerator = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(role -> role.equals("ROLE_MODERATOR"));

        model.addAttribute("UserName", principal.getName());
        model.addAttribute("isAdmin", isAdmin);
        model.addAttribute("isModerator", isModerator);

        session.setAttribute("fromHomePage", true);
        session.setAttribute("GATE_OK", true);
        return "homePage";
    }
}
