package com.example.login_service.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestTemplate;

@Configuration
public class RestTemplateConfig {

    /**
     * Uses JVM default SSL context.
     *
     * Currently Kubernetes pod already sets:
     *   -Djavax.net.ssl.trustStore=/trust/cacerts
     *   -Djavax.net.ssl.trustStorePassword=changeit
     *
     * So HTTPS to internal services (8443) will work automatically.
     */
    @Bean
    public RestTemplate restTemplate() {
        return new RestTemplate();
    }
}
