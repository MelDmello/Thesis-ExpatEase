package com.example.login_service.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

import java.util.Map;

/*
 * SECURITY STATUS: CLOUDFLARE TURNSTILE SERVER-SIDE VERIFICATION CLIENT
 *
 * This component validates Turnstile challenge tokens by calling Cloudflare’s
 * siteverify endpoint. It supports the pre-login gate that reduces automated
 * traffic and repeated scripted login attempts.
 */

@Component
public class TurnstileVerifier {

    @Value("${turnstile.secret}")
    private String secret;

    private final RestTemplate rest;

    public TurnstileVerifier() {
        SimpleClientHttpRequestFactory f = new SimpleClientHttpRequestFactory();
        f.setConnectTimeout(2500);
        f.setReadTimeout(2500);
        this.rest = new RestTemplate(f);
    }

    /*
     * Validates a Turnstile token against Cloudflare.
     *
     * Security behavior:
     *  - Fails closed: missing token or missing secret => false
     *  - Uses HTTPS endpoint for verification
     *  - Optionally includes client IP for additional context (remoteip)
     */
    public boolean verify(String token, String ip) {
        if (token == null || token.isBlank() || secret == null || secret.isBlank()) return false;

        String url = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("secret", secret);
        body.add("response", token);

        if (ip != null && !ip.isBlank()) body.add("remoteip", ip);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        ResponseEntity<Map> resp = rest.postForEntity(url, new HttpEntity<>(body, headers), Map.class);
        if (!resp.getStatusCode().is2xxSuccessful() || resp.getBody() == null) return false;

        Object ok = resp.getBody().get("success");
        return Boolean.TRUE.equals(ok);
    }
}
