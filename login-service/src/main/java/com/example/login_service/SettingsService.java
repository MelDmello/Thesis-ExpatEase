package com.example.login_service;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import com.example.login_service.model.User;
import com.example.login_service.repository.UserRepo;

/*
 * SECURITY ROLE OF THIS SERVICE
 *
 * The SettingsService manages credential updates (username and password)
 * for authenticated users.
 *
 * This component enforces:
 *  - Current password verification before any modification
 *  - Prevention of username duplication
 *  - Prevention of password reuse
 *  - Secure password hashing using PasswordEncoder
 *  - Credential version increment for token invalidation
 *
 * The service assumes that authentication has already been performed
 * by Spring Security and that the provided User object represents
 * the currently authenticated principal.
 */

@Service
public class SettingsService {

    private final UserRepo repo;
    private final PasswordEncoder encoder;

    public SettingsService(UserRepo repo, PasswordEncoder encoder) {
        this.repo = repo;
        this.encoder = encoder;
    }

    /*
     * Updates username and/or password of the authenticated user.
     *
     * SECURITY CONTROLS:
     *
     * 1. Current Password Verification:
     *    The submitted current password must match the stored hash.
     *    This prevents unauthorized credential modification if a session
     *    is hijacked but the attacker does not know the existing password.
     *
     * 2. Username Uniqueness Check:
     *    The repository validates that the requested username does not
     *    already exist, preventing account collision or impersonation.
     *
     * 3. Password Reuse Prevention:
     *    The new password cannot match the current password hash.
     *    This enforces credential rotation.
     *
     * 4. Secure Password Storage:
     *    New passwords are encoded using PasswordEncoder before persistence.
     *    Plaintext passwords are never stored.
     *
     * 5. Credential Version Increment:
     *    The credentialsVersion field is incremented after modification.
     *    This enables JWT invalidation strategies across microservices,
     *    ensuring previously issued tokens become obsolete.
     *
     * If no changes are detected, the method returns without persisting.
     */
    public User updateCredentials(User authedUser,
                                  String currentPassword,
                                  String newUsername,
                                  String newPassword) {

        // Verify that the provided current password matches the stored hash
        if (!encoder.matches(currentPassword, authedUser.getPassword())) {
            throw new IllegalArgumentException("Current password is incorrect.");
        }

        boolean changed = false;

        // USERNAME UPDATE LOGIC
        // Ensures non-empty value and prevents duplication
        if (StringUtils.hasText(newUsername) && 
            !newUsername.equals(authedUser.getUsername())) {

            String desired = newUsername.trim();

            // Enforces uniqueness at application level
            if (repo.existsByUsername(desired)) {
                throw new IllegalStateException("Username already taken.");
            }

            authedUser.setUsername(desired);
            changed = true;
        }

        // PASSWORD UPDATE LOGIC
        // Ensures new password differs from current one
        if (StringUtils.hasText(newPassword)) {

            // Prevent reuse of the same password
            if (encoder.matches(newPassword, authedUser.getPassword())) {
                throw new IllegalArgumentException(
                        "New password must be different from current.");
            }

            // Secure hashing before persistence
            authedUser.setPassword(encoder.encode(newPassword));
            changed = true;
        }

        // If nothing changed, avoid unnecessary database write
        if (!changed) return authedUser;

        // Increment version to support JWT invalidation mechanisms
        authedUser.setCredentialsVersion(
                authedUser.getCredentialsVersion() + 1);

        return repo.save(authedUser);
    }
}
