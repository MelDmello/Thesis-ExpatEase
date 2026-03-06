package com.example.translators_service;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/*
 * SECURITY STATUS: NO SECURITY CONFIGURATION
 *
 * - No Spring Security dependency configured.
 * - No JWT validation.
 * - No OAuth2 integration.
 * - No API Gateway enforcement.
 * - No global method security.
 *
 * This service runs independently and accepts all HTTP requests
 * without authentication or authorization checks.
 */

@SpringBootApplication(scanBasePackages = "com.example.translators_service")
public class TranslatorsServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(TranslatorsServiceApplication.class, args);
    }
}
