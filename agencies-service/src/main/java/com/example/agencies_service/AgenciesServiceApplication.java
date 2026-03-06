package com.example.agencies_service;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/*
 * Main entry class for the Agencies microservice.
 * 
 * This class bootstraps the Spring Boot application.
 * There are no security configurations defined here.
 * 
 * Weak security observation:
 * - No explicit security configuration.
 * - No restriction on component scanning.
 * - Application starts without enforcing authentication rules at service level.
 * 
 * In a production-grade microservices system, security configuration 
 * (e.g., resource server config for JWT validation) should exist here 
 * or in a dedicated configuration class.
 */
@SpringBootApplication
public class AgenciesServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(AgenciesServiceApplication.class, args);
    }
}

