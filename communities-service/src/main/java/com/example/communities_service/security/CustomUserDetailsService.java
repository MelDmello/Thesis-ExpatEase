package com.example.communities_service.security;

import org.springframework.security.core.userdetails.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;

import java.util.Collections;

/**
 * Custom UserDetails service adapted for JWT-based authentication.
 *
 * This service does NOT load users from a database.
 * Instead, UserDetails objects are constructed directly from validated JWT claims.
 *
 * This design fits a stateless microservice where:
 *  - Authentication happens once (login-service)
 *  - Identity + role are propagated via JWT
 *  - This service only trusts cryptographically verified tokens
 */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    /**
     * Not used because this service does not perform credential-based authentication.
     *
     * In this architecture:
     *  - Username/password validation is handled elsewhere
     *  - JwtFilter extracts identity and role from the token
     */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        throw new UnsupportedOperationException("Use JWT to create UserDetails directly.");
    }

    /**
     * Builds a Spring Security UserDetails object from JWT claims.
     *
     * The role is converted into a Spring Security authority format:
     *   ROLE_<ROLE_NAME>
     *
     * No password is required because authentication already occurred
     * during token issuance.
     */
    public UserDetails buildUserDetails(String username, String role) {
        return new User(
                username,
                "N/A",
                Collections.singleton(new SimpleGrantedAuthority("ROLE_" + role))
        );
    }
}
