package com.example.communities_service.security;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Spring Security configuration for the Communities Service.
 *
 * Security goals:
 *  - Enforce JWT-based stateless authentication for protected routes.
 *  - Allow public access to static assets and login entry points.
 *  - Permit WebSocket handshake endpoint (STOMP/SockJS) while still relying on
 *    WebSocket-level interceptors for frame-level authorization.
 *  - Apply a strict Content-Security-Policy for the chat UI.
 */
@Configuration
@EnableWebSecurity
public class CommunitiesSecurityConfig {


    @Autowired
    private JwtFilter jwtFilter;

    /**
     * Defines the SecurityFilterChain that Spring Security applies to incoming HTTP requests.
     *
     * Key decisions:
     *  - CSRF disabled because the service runs stateless JWT auth (no server session).
     *  - SessionCreationPolicy.STATELESS prevents Spring Security from creating HTTP sessions.
     *  - Endpoint authorization rules enforce ROLE_MODERATOR on moderation routes.
     *  - Authentication failures redirect to "/" to funnel users to the login entry.
     *  - CSP headers reduce XSS risk for the chat page and related frontend assets.
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        /**
         * Content-Security-Policy for the UI.
         *
         * Notes:
         *  - script-src allows 'self' + cdnjs + Cloudflare Turnstile/challenge scripts
         *  - No 'unsafe-inline' for scripts because JS is served from /js/chat.js
         *  - style-src allows 'unsafe-inline' because chat.html contains <style> rules
         *  - connect-src allows:
         *      - same-origin fetch/XHR
         *      - ws:/wss: for SockJS/WebSocket connections
         *  - frame-src allows Cloudflare challenge if embedded in an iframe flow
         */
        String csp = String.join("; ",
                "default-src 'self'",
                "base-uri 'self'",
                "object-src 'none'",
                "frame-ancestors 'self'",
                "img-src 'self' data:",
                "style-src 'self' 'unsafe-inline'",
                "script-src 'self' https://cdnjs.cloudflare.com https://challenges.cloudflare.com",
                "connect-src 'self' ws: wss:",
                "frame-src https://challenges.cloudflare.com"
        );

        return http
            /**
             * CSRF disabled:
             * This service uses stateless JWT authentication (typically via HttpOnly cookie).
             */
            .csrf(csrf -> csrf.disable())

            /**
             * CORS hook left enabled (default config block).
             */
            .cors(cors -> {})

            /**
             * Security headers:
             *  - frameOptions disabled (explicitly) because  control framing via CSP and/or need
             *    Cloudflare challenge flows depending on deployment.
             *  - CSP applied to constrain resource loading and reduce XSS risk.
             */
            .headers(h -> h
                .frameOptions(f -> f.disable())
                .contentSecurityPolicy(cspPolicy -> cspPolicy.policyDirectives(csp))
            )

            /**
             * Stateless sessions:
             * No server-side HTTP session storage; JWT carries the auth state.
             */
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            /**
             * Authorization rules:
             *  - static resources and websocket handshake permitted
             *  - "/" and "/login" permitted to allow entry to login UI
             *  - moderation endpoints locked to ROLE_MODERATOR
             *  - chat and API endpoints require authentication
             */
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/css/**","/js/**","/images/**","/webjars/**").permitAll()
                .requestMatchers("/ws/**").permitAll()

                .requestMatchers("/", "/login").permitAll()

                .requestMatchers(HttpMethod.GET,  "/chatroom/requests").hasRole("MODERATOR")
                .requestMatchers(HttpMethod.POST, "/chatroom/approve/**").hasRole("MODERATOR")
                .requestMatchers(HttpMethod.POST, "/chatroom/reject/**").hasRole("MODERATOR")

                .requestMatchers("/chatroom/**", "/api/chat/**").authenticated()
                .anyRequest().authenticated()
            )

            /**
             * Authentication entry point:
             * Instead of returning 401/403 JSON, redirect to "/" (login landing).
             */
            .exceptionHandling(ex -> ex
                    .authenticationEntryPoint((req, res, e) -> res.sendRedirect("/"))
                )

            /**
             * JWT filter placement:
             * Run before UsernamePasswordAuthenticationFilter so the request is already
             * authenticated (SecurityContext populated) when authorization rules execute.
             */
            .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
            .build();
    }
}
