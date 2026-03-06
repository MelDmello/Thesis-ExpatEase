package com.example.complaint_service.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Gatekeeper for the complaint UI routes.
 *
 * When enabled, /complaints/** routes must be opened inside an iframe.
 * A modern browser sends Sec-Fetch-Dest with values like "iframe", "document", etc.
 *
 * Benefit:
 * - discourages direct-link access to internal service pages
 */
@Component
public class IframeOnlyFilter extends OncePerRequestFilter {

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        // Filter only complaint endpoints; everything else follows the normal chain.
        return path == null || !path.startsWith("/complaints/");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        // Sec-Fetch-Dest: iframe | document | empty (older clients)
        String dest = request.getHeader("Sec-Fetch-Dest");
        boolean iframe = "iframe".equalsIgnoreCase(dest);

        /*
         * Strict mode:
         * - missing header or a non-iframe destination triggers a block
         * If that proves too harsh for certain clients, soften this check
         * by allowing null dest for a known reverse proxy.
         */
        if (!iframe) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("text/plain");
            response.getWriter().write("Open complaints via HomePage.");
            return;
        }

        filterChain.doFilter(request, response);
    }
}
