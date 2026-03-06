package com.example.register_service.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Spring Security configuration for the Register Service.
 *
 * Goals:
 * - Allow unauthenticated access only to registration + health/check routes
 * - Block accidental exposure of any other endpoints
 *
 * Security:
 * - /register-user must remain public so new users can sign up
 * - /check can remain public for basic connectivity/health validation
 * - Any future internal/admin endpoints should require auth automatically
 */
@Configuration
public class RegisterSecurityConfig {

    /**
     * Configures request authorization rules and basic security settings.
     *
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/register-user", "/check").permitAll()
                .anyRequest().authenticated()
            );
        return http.build();
    }

    /**
     * Password hashing component.
     *
     * BCrypt provides adaptive hashing, helping resist brute-force attacks
     * better than fast hashes.
     *
     * Operational note:
     * - In production, consider tuning BCrypt strength and monitoring CPU impact.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
