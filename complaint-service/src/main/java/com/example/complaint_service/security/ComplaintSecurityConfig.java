package com.example.complaint_service.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;

/**
 * Spring Security configuration for the complaint microservice.
 *
 * Goals:
 * - stateless auth via JWT (cookie-based)
 * - restrict /complaints/** to authenticated users
 * - reject every other non-static route
 * - allow embedding in a same-origin iframe (HomePage host)
 * - optionally enforce "iframe-only" access for complaint routes
 */
@Configuration
@EnableWebSecurity
public class ComplaintSecurityConfig {


    @Autowired
    private JwtFilter jwtFilter;

    @Autowired
    private IframeOnlyFilter iframeOnlyFilter;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
            .csrf(csrf -> csrf.disable())
            .headers(headers -> headers
                .frameOptions(frame -> frame.sameOrigin())
                .contentSecurityPolicy(csp -> csp
                    .policyDirectives("frame-ancestors 'self'")
                )
            )
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/css/**", "/js/**", "/images/**", "/favicon.ico", "/sw.js", "/actuator/**").permitAll()
                .requestMatchers("/complaints/**").authenticated()
                .anyRequest().denyAll()
            )
            .exceptionHandling(ex -> ex
                .authenticationEntryPoint((req, res, e) -> res.sendRedirect("/"))
            )

            // Stateless: SecurityContext rebuilt per request from the JWT cookie.
            .sessionManagement(sess -> sess.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            // Iframe check first, then JWT parsing/auth.
            .addFilterBefore(iframeOnlyFilter, UsernamePasswordAuthenticationFilter.class)
            .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)

            .build();
    }
}
