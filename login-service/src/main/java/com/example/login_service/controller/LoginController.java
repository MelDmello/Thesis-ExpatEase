package com.example.login_service.controller;

import java.util.HashMap;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.*;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

import com.example.login_service.repository.UserRepo;
import com.example.login_service.security.JwtService;

import jakarta.servlet.http.HttpServletResponse;

/*
 * SECURITY STATUS: AUTH ENTRYPOINT (LOGIN + REGISTRATION HANDOFF)
 *
 * This controller provides:
 *  - Public UI entry routes (login/register pages)
 *  - Registration forwarding to register-service
 *  - Username/password authentication via Spring Security
 *  - JWT issuance and storage in an HttpOnly cookie
 *
 * Main security controls:
 *  - Authentication handled via AuthenticationManager (credential verification)
 *  - JWT created only after successful authentication
 *  - JWT stored as HttpOnly cookie (reduces JavaScript token theft)
 *  - Secure cookie flag enabled (cookie sent only over HTTPS)
 */

@Controller
public class LoginController {

    @Autowired private UserRepo userRepo;
    @Autowired private RestTemplate restTemplate;
    @Autowired private JwtService jwtService;
    @Autowired private AuthenticationManager authManager;

    @GetMapping({"/", "/auth", "/auth/"})
    public String rootToLogin() {
        return "login";
    }

    /*
     * Registration handoff endpoint.
     *
     * Security notes:
     *  - Performs only basic checks: password confirmation + existing username check.
     *  - Sends credentials to register-service over internal HTTPS; cluster controls
     *    should prevent interception (mTLS if available, NetworkPolicy, restricted ingress).
     *  - Error messages are generalized in UI, but stack traces printed to logs may
     *    reveal internal topology or exception details.
     */
    @PostMapping({"/set-user", "/auth/set-user"})
    public String registerUser(@RequestParam("username") String username,
                               @RequestParam("password1") String password1,
                               @RequestParam("password2") String password2,
                               Model model) {

        if (!password1.equals(password2)) {
            model.addAttribute("registerFail", "Passwords do not match.");
            return "register";
        }

        // Application-side username existence check (should be backed by a DB uniqueness constraint)
        if (userRepo.findByUsername(username) != null) {
            model.addAttribute("registerFail", "User already exists.");
            return "register";
        }

        Map<String, String> payload = new HashMap<>();
        payload.put("username", username);
        payload.put("password", password1);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<Map<String, String>> request = new HttpEntity<>(payload, headers);

        try {
            String resp = restTemplate.postForObject(
                    "https://register-service:8443/register-user",
                    request,
                    String.class
            );

            // Logging note: avoid printing sensitive or internal details in production logs
            System.out.println("Register-service response: " + resp);

            model.addAttribute("registerSuccess", "Successfully registered! Please login.");
            return "login";
        } catch (Exception e) {
            // Logging note: stack traces may expose internal hostnames and error details
            e.printStackTrace();
            model.addAttribute("registerFail", "Registration failed: " + e.getMessage());
            return "register";
        }
    }

    /*
     * Authentication endpoint.
     *
     * Security controls:
     *  - Delegates credential verification to AuthenticationManager
     *  - Generates a signed JWT after successful authentication
     *  - Stores JWT in an HttpOnly + Secure cookie
     *
     * Cookie security implications:
     *  - SameSite=None allows cross-site cookie sending (needed for some SSO flows),
     *    but increases CSRF exposure unless CSRF defenses are applied elsewhere.
     *
     * Role handling:
     *  - Uses the first authority only; if multiple roles exist, downstream authorization
     *    may become inconsistent with the account’s actual privileges.
     */
    @PostMapping({"/authenticate", "/auth/authenticate"})
    public String authenticate(@RequestParam String username,
                               @RequestParam String password,
                               HttpServletResponse response,
                               Model model) {
        try {
            Authentication authentication = authManager.authenticate(
                    new UsernamePasswordAuthenticationToken(username, password)
            );

            UserDetails userDetails = (UserDetails) authentication.getPrincipal();

            String role = userDetails.getAuthorities().stream()
                    .findFirst()
                    .map(a -> a.getAuthority().replace("ROLE_", ""))
                    .orElse("USER");

            String token = jwtService.generateToken(userDetails.getUsername(), role);

            // Manual Set-Cookie construction: must remain consistent with security settings across services
            String cookieString = "jwt=" + token
                    + "; Path=/"
                    + "; HttpOnly"
                    + "; SameSite=None"
                    + "; Secure";

            response.setHeader("Set-Cookie", cookieString);

            return "redirect:/auth/homePage";

        } catch (Exception e) {
            // Generic error to avoid account enumeration or credential hints
            model.addAttribute("loginError", "Invalid username or password.");
            return "login";
        }
    }
}
