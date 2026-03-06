package com.example.login_service.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.ForwardedHeaderFilter;
import org.thymeleaf.extras.springsecurity6.dialect.SpringSecurityDialect;

/*
 * SECURITY STATUS: LOGIN-SERVICE SECURITY FILTER CHAIN CONFIGURATION
 *
 * This configuration defines:
 *  - Which routes are public vs authenticated vs role-restricted
 *  - JWT cookie authentication via JwtFilter
 *  - A session-based "puzzle" gate via PuzzleGateFilter
 *  - Security headers including a Content Security Policy (CSP)
 *  - Logout behavior (cookie deletion + session invalidation)
 *  - Reverse-proxy header handling for Kubernetes ingress / gateways
 *
 * Key design choices and implications:
 *
 * 1) CSRF disabled:
 *    csrf().disable() removes Spring's CSRF protection.
 *    When authentication relies on cookies (jwt cookie), browsers attach cookies automatically,
 *    so POST/PUT/DELETE routes become CSRF-sensitive. If CSRF stays disabled, mitigation must
 *    be provided elsewhere (SameSite strategy, double-submit token, gateway CSRF, or strict API design).
 *
 * 2) Route authorization:
 *    - Public endpoints include login/registration and the puzzle verification flow.
 *    - "/admin/**" and "/auth/admin/**" restricted to ROLE_ADMIN.
 *    - Everything else requires authentication by default.
 *
 * 3) CSP enforcement:
 *    Adds a restrictive CSP to reduce XSS impact by limiting script/style/frame origins.
 *    The policy explicitly allows Cloudflare challenge origins used by the puzzle flow.
 *
 * 4) Session policy:
 *    IF_REQUIRED allows session creation for the puzzle-gate workflow.
 *    JWT authentication otherwise keeps the system closer to stateless auth, but
 *    the puzzle gate introduces session state into the login-service.
 *
 * 5) Filter ordering:
 *    - PuzzleGateFilter runs before UsernamePasswordAuthenticationFilter.
 *    - JwtFilter also runs before UsernamePasswordAuthenticationFilter.
 *    Filter order matters because it controls which authentication context exists
 *    before authorization rules are evaluated.
 *
 * 6) Kubernetes / reverse proxy:
 *    ForwardedHeaderFilter enables correct redirect and URL generation when the service
 *    sits behind an Ingress path prefix (e.g., "/auth") and uses X-Forwarded-* headers.
 */

@Configuration
public class LoginSecurityConfig {

    @Autowired private JwtFilter jwtFilter;
    @Autowired private PuzzleGateFilter puzzleGateFilter;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(
                    "/", "/login", "/register", "/set-user", "/authenticate",
                    "/puzzle", "/puzzle/verify",

                    // gateway-prefixed public routes
                    "/auth/", "/auth/login", "/auth/register", "/auth/set-user", "/auth/authenticate",
                    "/auth/puzzle", "/auth/puzzle/verify",

                    "/favicon.ico", "/css/**", "/js/**", "/images/**", "/webjars/**"
                ).permitAll()

                // authenticated UI routes
                .requestMatchers("/homePage", "/settings", "/auth/homePage", "/auth/settings").authenticated()

                // admin-only routes
                .requestMatchers("/admin/**", "/auth/admin/**").hasRole("ADMIN")

                // default: block everything else unless authenticated
                .anyRequest().authenticated()
            )

            .headers(h -> h
                .frameOptions(f -> f.sameOrigin())
                .contentSecurityPolicy(csp -> csp.policyDirectives(
                    "default-src 'self'; " +
                    "script-src 'self' https://challenges.cloudflare.com; " +
                    "style-src 'self' 'unsafe-inline'; " +
                    "img-src 'self' data: https://challenges.cloudflare.com; " +
                    "frame-src 'self' https://challenges.cloudflare.com; " +
                    "connect-src 'self' https://challenges.cloudflare.com; " +
                    "base-uri 'self'; " +
                    "frame-ancestors 'self'"
                ))
            )

            /*
             * Logout handling:
             * - Invalidates server session (used by puzzle gate)
             * - Deletes JWT cookie and JSESSIONID cookie
             * - Redirects to login with a logout indicator
             */
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout")
                .invalidateHttpSession(true)
                .deleteCookies("jwt", "JSESSIONID")
            )

            /*
             * Session creation policy:
             * IF_REQUIRED permits sessions for the puzzle gate workflow.
             * In a multi-replica Kubernetes deployment, session state requires stickiness
             * or external session storage to avoid inconsistent gate behavior.
             */
            .sessionManagement(sess -> sess.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))

            /*
             * Custom filters:
             * - puzzleGateFilter can block/redirect before login is completed
             * - jwtFilter establishes Authentication from a JWT cookie
             */
            .addFilterBefore(puzzleGateFilter, UsernamePasswordAuthenticationFilter.class)
            .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    @Bean
    public WebSecurityCustomizer webSecurityCustomizer() {
        return web -> web.ignoring().requestMatchers(
            "/favicon.ico", "/css/**", "/js/**", "/images/**", "/webjars/**"
        );
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SpringSecurityDialect springSecurityDialect() {
        return new SpringSecurityDialect();
    }


    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    @Bean
    public ForwardedHeaderFilter forwardedHeaderFilter() {
        return new ForwardedHeaderFilter();
    }
}
