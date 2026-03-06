package com.example.admin_service.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.client.RestTemplate;
import org.thymeleaf.extras.springsecurity6.dialect.SpringSecurityDialect;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;

/**
 * Spring Security configuration for the Admin Service.
 *
 * Responsibilities:
 * - Restrict access to ADMIN users only
 * - Integrate JWT authentication filter
 * - Configure password encoding
 */
@Configuration
@EnableWebSecurity
public class AdminSecurityConfig {

    @Autowired
    private JwtFilter jwtFilter;

    /**
     * Defines the security filter chain.
     *
     * - Disables CSRF (JWT-based authentication)
     * - Restricts admin routes to users with ADMIN role
     * - Registers JWT filter before Spring's default authentication filter
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
            .headers(headers -> headers
                .frameOptions(frame -> frame.disable())
            )
            .csrf(csrf -> csrf.disable())  // disabled due to JWT-based authentication
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/", "/admin/manage/**","/auth/admin/manage/**", "/css/**", "/js/**").hasRole("ADMIN")
                .requestMatchers("/admin/api/**").hasRole("ADMIN")
            )
            .sessionManagement(sess -> sess
                .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
            )
            .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
            .build();
    }


    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SpringSecurityDialect springSecurityDialect() {
        return new SpringSecurityDialect();
    }

    /**
     * Used for inter-service communication if needed.
     */
    @Bean
    public RestTemplate restTemplate() {
        return new RestTemplate();
    }

    /**
     * Exposes AuthenticationManager for authentication operations.
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }
}
