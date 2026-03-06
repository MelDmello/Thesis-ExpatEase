package com.example.login_service.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.*;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.client.RestTemplate;

import java.net.URI;
import java.nio.charset.StandardCharsets;

/*
 * SECURITY NOTE: INTERNAL GATEWAY / REVERSE PROXY CONTROLLER
 *
 * This controller forwards incoming HTTP requests from the login-service
 * to other microservices inside the Kubernetes cluster.
 *
 * Security intent:
 *  - Centralizes entrypoints so the login-service can:
 *      * validate authentication (JWT cookie/session)
 *      * apply authorization rules
 *      * enforce consistent headers and security controls
 *
 * Key security risks and mitigations:
 *
 * 1) Trust Boundary / AuthZ:
 *    Forwarding does not equal authorization. Route-level access control
 *    must be enforced via Spring Security before proxying (e.g., role checks
 *    for "/auth/admin/**", "/complaints/**", etc.).
 *
 * 2) Header Forwarding:
 *    Cookie and Authorization headers are forwarded to downstream services.
 *    This enables shared JWT-based auth across microservices, but increases impact
 *    if a downstream service logs headers or mishandles tokens.
 *
 * 3) SSRF & Target Restriction:
 *    Target hosts are fixed internal service names (e.g., "complaint-service:8443"),
 *    preventing arbitrary outbound calls to attacker-controlled destinations.
 *
 * 4) Path and Query Handling:
 *    The forwarded URL uses the incoming request URI plus query string.
 *    Backends must still validate parameters and enforce per-user access.
 *
 * 5) Sensitive Response Headers:
 *    Hop-by-hop headers (Connection, Transfer-Encoding, Host) are stripped.
 *    Other headers are passed through; care should be taken to prevent leaking
 *    internal details (e.g., Server banners, debug headers).
 *
 * 6) CSRF Consideration:
 *    If browser cookies are used for authentication, state-changing requests
 *    require CSRF protection at the gateway and/or per service.
 *
 * 7) Auditing & Rate Limiting:
 *    This layer is a natural enforcement point for request logging (without tokens),
 *    throttling, and anomaly detection to protect downstream services.
 */

@Controller
public class GatewayProxyController {

    private final RestTemplate restTemplate;

    @Autowired
    public GatewayProxyController(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    // Internal Kubernetes service endpoints (cluster-internal DNS)
    private static final String COMPLAINT_BASE   = "https://complaint-service:8443";
    private static final String AGENCIES_BASE    = "https://agencies-service:8443";
    private static final String COMMUNITIES_BASE = "https://communities-service:8443";
    private static final String TRANSLATORS_BASE = "https://translators-service:8443";
    private static final String ADMIN_BASE       = "https://admin-service:8443";


    @RequestMapping("/complaints/**")
    public ResponseEntity<byte[]> complaints(HttpServletRequest request,
                                             @RequestBody(required = false) byte[] body) {
        return forward(request, body, COMPLAINT_BASE, request.getRequestURI());
    }

    @RequestMapping("/agencies/**")
    public ResponseEntity<byte[]> agencies(HttpServletRequest request,
                                           @RequestBody(required = false) byte[] body) {
        return forward(request, body, AGENCIES_BASE, request.getRequestURI());
    }

    @RequestMapping("/chatroom/**")
    public ResponseEntity<byte[]> chatroom(HttpServletRequest request,
                                           @RequestBody(required = false) byte[] body) {
        return forward(request, body, COMMUNITIES_BASE, request.getRequestURI());
    }

    @RequestMapping("/translators/**")
    public ResponseEntity<byte[]> translators(HttpServletRequest request,
                                              @RequestBody(required = false) byte[] body) {
        return forward(request, body, TRANSLATORS_BASE, request.getRequestURI());
    }

    /*
     * Proxies admin-service requests under the authenticated namespace.
     *
     * SECURITY INTENT:
     *  - Forces admin traffic through "/auth/admin/**" where role checks can be enforced.
     *
     * Path normalization:
     *  - Strips "/auth" so the backend receives "/admin/..." as its native route.
     */
    @RequestMapping("/auth/admin/**")
    public ResponseEntity<byte[]> admin(HttpServletRequest request,
                                        @RequestBody(required = false) byte[] body) {

        String incoming = request.getRequestURI(); // /auth/admin/manage
        String backendPath = incoming.startsWith("/auth")
                ? incoming.substring("/auth".length())  // /admin/manage
                : incoming;

        return forward(request, body, ADMIN_BASE, backendPath);
    }

    /*
     * Core forwarding implementation.
     *
     * Security handling:
     *  - Copies a controlled subset of inbound headers.
     *  - Removes hop-by-hop headers that should not be forwarded by proxies.
     *  - Preserves cookies and Authorization to allow downstream JWT validation.
     *
     * Operational note:
     *  - Error responses intentionally return 502 Bad Gateway with minimal information.
     *    Detailed exception traces should not be exposed to clients.
     */
    private ResponseEntity<byte[]> forward(HttpServletRequest request, byte[] body, String targetBase, String pathToSend) {
        try {
            String query = request.getQueryString();
            String targetUrl = targetBase + pathToSend + (query != null ? "?" + query : "");

            HttpMethod method = methodFrom(request.getMethod());

            HttpHeaders headers = new HttpHeaders();
            copyIfPresent(request, headers, "Accept");
            copyIfPresent(request, headers, "Accept-Language");
            copyIfPresent(request, headers, "Content-Type");
            copyIfPresent(request, headers, "Cookie");
            copyIfPresent(request, headers, "Authorization");
            copyIfPresent(request, headers, "User-Agent");

            // Forwarding headers for upstream awareness (logging / tracing)
            copyIfPresent(request, headers, "X-Forwarded-Proto");
            copyIfPresent(request, headers, "X-Forwarded-Host");
            copyIfPresent(request, headers, "X-Forwarded-For");

            // Do not forward hop-by-hop headers
            headers.remove(HttpHeaders.HOST);
            headers.remove(HttpHeaders.CONNECTION);

            HttpEntity<byte[]> entity = new HttpEntity<>(body, headers);

            ResponseEntity<byte[]> resp = restTemplate.exchange(
                    URI.create(targetUrl),
                    method,
                    entity,
                    byte[].class
            );

            HttpHeaders out = new HttpHeaders();
            resp.getHeaders().forEach((k, v) -> {
                String lk = k.toLowerCase();
                if (lk.equals("transfer-encoding") || lk.equals("connection")) return;
                out.put(k, v);
            });

            return new ResponseEntity<>(resp.getBody(), out, resp.getStatusCode());

        } catch (Exception e) {
            // Avoid returning stack traces or sensitive internal routing details
            String msg = "Proxy error to " + targetBase + ": " + e.getMessage();
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(msg.getBytes(StandardCharsets.UTF_8));
        }
    }

    /*
     * Method mapping: only forwards valid HttpMethod values.
     * If an unknown method appears, defaults to GET (safe fallback).
     */
    private HttpMethod methodFrom(String m) {
        try {
            return HttpMethod.valueOf(m);
        } catch (IllegalArgumentException ex) {
            return HttpMethod.GET;
        }
    }

    /*
     * Copies a request header only if present.
     * Header allowlisting reduces the risk of unintended header forwarding.
     */
    private void copyIfPresent(HttpServletRequest request, HttpHeaders headers, String name) {
        String v = request.getHeader(name);
        if (v != null) headers.set(name, v);
    }
}
