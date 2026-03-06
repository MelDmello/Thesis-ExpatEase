package com.example.admin_service.security;

import org.springframework.security.core.userdetails.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;

import java.util.Collections;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // This method is not used in this service, because we build UserDetails in JwtFilter
        throw new UnsupportedOperationException("Use JWT to create UserDetails directly.");
    }

    public UserDetails buildUserDetails(String username, String role) {
        return new User(
                username,
                "N/A", // password not needed
                Collections.singleton(new SimpleGrantedAuthority("ROLE_" + role))
        );
    }
}

