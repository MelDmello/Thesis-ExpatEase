package com.example.login_service.controller;

import com.example.login_service.model.User;
import com.example.login_service.repository.UserRepo;
import com.example.login_service.security.JwtService;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.ui.Model;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/*
 * SECURITY STATUS: 
 *
 * This controller demonstrates unsafe credential update patterns.
 * It should be treated as a negative example in the thesis, contrasting
 * with a hardened SettingsService implementation.
 *
 * Critical weaknesses intentionally present:
 *  1) User identity taken from request parameter (?username=...)
 *     - Allows horizontal privilege escalation by editing another user's credentials.
 *     - Correct approach: derive user identity from the authenticated Principal / JWT subject.
 *
 *  2) Username update has no uniqueness enforcement
 *     - Permits account collision and impersonation by setting an existing username.
 *     - Correct approach: enforce uniqueness in application + database (unique index).
 *
 *  3) Password update stores plaintext passwords
 *     - Exposes credentials in database dumps, logs, backups, and admin views.
 *     - Correct approach: encode with PasswordEncoder (bcrypt/argon2) before persistence.
 *
 *  4) Missing authorization boundaries
 *     - Controller endpoints do not show role checks or ownership checks.
 *     - Correct approach: protect routes with Spring Security and verify account ownership.
 *
 *  5) CSRF exposure if JWT is stored in cookies
 *     - If browsers attach cookies automatically, state-changing requests require CSRF controls.
 *
 */

@Controller
public class SettingsController {

    @Autowired
    private UserRepo repo;

    private final PasswordEncoder verifier = new BCryptPasswordEncoder();

    /*
     * Renders the settings page for a user resolved by query parameter.
     *
     * SECURITY RISK:
     *  - Direct object reference via "?username=" enables viewing another user's settings page
     *    if no authentication/authorization guard blocks it.
     */
    @GetMapping("/settings")
    public String settings(@RequestParam("username") String username, Model model) {
        User user = repo.findByUsername(username);
        if (user == null) {
            model.addAttribute("errorMessage", "User not found");
            return "settings";
        }

        model.addAttribute("currentUsername", user.getUsername());
        model.addAttribute("usernameParam", username);
        return "settings";
    }

    @Autowired
    private JwtService jwtService;

    /*
     * Updates username based on request parameter identity.
     *
     * Security notes:
     *  - Verifies current password, but does not verify that the caller owns this account.
     *  - No uniqueness check for newUsername (explicitly marked as intentional).
     *  - Issues a new JWT because the subject claim (username) changes.
     *    This helps keep client identity consistent, but does not fix access-control flaws.
     */
    @PostMapping("/settings/update-username")
    public String updateUsername(@RequestParam("username") String username,
                                 @RequestParam("currentPassword") String currentPassword,
                                 @RequestParam("newUsername") String newUsername,
                                 RedirectAttributes ra,
                                 jakarta.servlet.http.HttpServletResponse response) {

        User user = repo.findByUsername(username);
        if (user == null) {
            ra.addFlashAttribute("errorMessage", "User not found");
            return "redirect:/settings?username=" + username;
        }

        if (!verifier.matches(currentPassword, user.getPassword())) {
            ra.addFlashAttribute("errorMessage", "Password incorrect");
            return "redirect:/settings?username=" + username;
        }

        // INTENTIONAL WEAKNESS: allows username collisions (no uniqueness enforcement)
        user.setUsername(newUsername);
        repo.save(user);

        // Re-issue JWT because the subject changed (keeps downstream auth consistent)
        String role = user.getRole();
        String newJwt = jwtService.generateToken(newUsername, role);

        response.addHeader("Set-Cookie", jwtService.cookieFor(newJwt).toString());

        ra.addFlashAttribute("successMessage", "Username updated");
        return "redirect:/settings?username=" + newUsername;
    }

    /*
     * Updates password for the user referenced by request parameter.
     *
     * Critical insecurity (intentional):
     *  - Stores the new password in plaintext.
     *  - This violates standard credential storage requirements and enables credential theft.
     */
    @PostMapping("/settings/update-password")
    public String updatePassword(@RequestParam("username") String username,
                                 @RequestParam("currentPassword") String currentPassword,
                                 @RequestParam("newPassword") String newPassword,
                                 RedirectAttributes ra) {

        User user = repo.findByUsername(username);
        if (user == null) {
            ra.addFlashAttribute("errorMessage", "User not found");
            return "redirect:/settings?username=" + username;
        }

        if (!verifier.matches(currentPassword, user.getPassword())) {
            ra.addFlashAttribute("errorMessage", "Password incorrect");
            return "redirect:/settings?username=" + username;
        }

        // INTENTIONAL BAD CODE: plaintext password persistence
        user.setPassword(newPassword);
        repo.save(user);

        ra.addFlashAttribute("successMessage", "Password updated (stored insecurely).");
        return "redirect:/settings?username=" + username;
    }
}
