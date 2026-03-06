package com.example.communities_service.websocket;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.messaging.simp.config.ChannelRegistration;
import org.springframework.messaging.simp.config.MessageBrokerRegistry;
import org.springframework.web.socket.config.annotation.EnableWebSocketMessageBroker;
import org.springframework.web.socket.config.annotation.StompEndpointRegistry;
import org.springframework.web.socket.config.annotation.WebSocketMessageBrokerConfigurer;

/**
 * Central WebSocket/STOMP wiring for the service.
 *
 * What gets configured here:
 *  - STOMP endpoint: /ws (SockJS enabled for fallback transports)
 *  - Handshake pipeline: JWT cookie -> username attribute -> Principal assignment
 *  - Broker routing: /app for inbound controller mappings, /topic + /queue for broker destinations
 *  - Inbound channel interceptor: enforces authZ, membership checks, rate limits, payload limits
 */
@Configuration
@EnableWebSocketMessageBroker
public class WebSocketConfig implements WebSocketMessageBrokerConfigurer {


    private final JwtHandshakeInterceptor jwtHandshakeInterceptor;


    private final UserPrincipalHandshakeHandler userPrincipalHandshakeHandler;

    private final StompSecurityInterceptor stompSecurityInterceptor;

    /**
     * Allowed origin patterns for browser clients (use exact patterns in production).
     * Example: https://example.com, https://*.example.com
     */
    @Value("${ws.allowedOriginPatterns:*}")
    private String allowedOriginsPattern;

    public WebSocketConfig(JwtHandshakeInterceptor jwtHandshakeInterceptor,
                           UserPrincipalHandshakeHandler userPrincipalHandshakeHandler,
                           StompSecurityInterceptor stompSecurityInterceptor) {
        this.jwtHandshakeInterceptor = jwtHandshakeInterceptor;
        this.userPrincipalHandshakeHandler = userPrincipalHandshakeHandler;
        this.stompSecurityInterceptor = stompSecurityInterceptor;
    }

    /**
     * Routes messages:
     *  - Client -> server controllers: /app/**
     *  - Server -> clients (broker): /topic/**, /queue/**
     *  - Per-user routing: /user/** (Spring will map to /user/{name}/**)
     */
    @Override
    public void configureMessageBroker(MessageBrokerRegistry registry) {
        registry.setApplicationDestinationPrefixes("/app");
        registry.enableSimpleBroker("/topic", "/queue");

        // Enables @SendToUser and user-specific queues/topics.
        registry.setUserDestinationPrefix("/user");
    }

    /**
     * Registers the WebSocket endpoint used by the browser/mobile client.
     *
     * Order matters:
     *  - addInterceptors(jwtHandshakeInterceptor) runs during HTTP handshake
     *  - setHandshakeHandler(userPrincipalHandshakeHandler) turns attributes -> Principal
     *  - allowed origins protect from cross-site WS usage
     */
    @Override
    public void registerStompEndpoints(StompEndpointRegistry registry) {
        registry.addEndpoint("/ws")
                .setHandshakeHandler(userPrincipalHandshakeHandler)
                .addInterceptors(jwtHandshakeInterceptor)
                .setAllowedOriginPatterns(allowedOriginsPattern)
                .withSockJS();
    }

    /**
     * Adds the inbound interceptor that enforces:
     *  - authenticated CONNECT
     *  - membership checks for room topics/app destinations
     *  - rate limits and payload size limits for SEND frames
     */
    @Override
    public void configureClientInboundChannel(ChannelRegistration registration) {
        registration.interceptors(stompSecurityInterceptor);
    }
}
