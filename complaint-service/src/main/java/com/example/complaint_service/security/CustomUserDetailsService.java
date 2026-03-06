package com.example.complaint_service.security;

import org.springframework.security.core.userdetails.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;

import java.util.Collections;

/**
 * Minimal {@link UserDetailsService}.
 *
 * This service does not load users from a database.
 * Instead, the JWT already contains the subject + role, and {@link JwtFilter}
 * constructs the authenticated principal for the current request.
 */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        /*
         * Kept for Spring Security compatibility.
         * JWT path builds the UserDetails directly, so calling this method would
         * signal an unexpected auth flow.
         */
        throw new UnsupportedOperationException("JWT flow builds UserDetails in JwtFilter.");
    }

    /**
     * Helper for building a Spring Security principal from token claims.
     *
     * @param username token subject
     * @param role     role claim without the ROLE_ prefix (e.g., ADMIN, MODERATOR)
     */
    public UserDetails buildUserDetails(String username, String role) {
        return new User(
                username,
                "N/A", // password unused in JWT-only flow
                Collections.singleton(new SimpleGrantedAuthority("ROLE_" + role))
        );
    }
}
