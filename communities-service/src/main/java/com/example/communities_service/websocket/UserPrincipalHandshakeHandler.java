package com.example.communities_service.websocket;

import org.springframework.http.server.ServerHttpRequest;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.support.DefaultHandshakeHandler;

import java.security.Principal;
import java.util.Map;

/**
 * Converts a handshake attribute into the WebSocket Principal.
 *
 * Upstream:
 *  - JwtHandshakeInterceptor stores "username" in the attributes map.
 *
 * Downstream:
 *  - Spring uses this Principal for:
 *      - accessor.getUser() inside interceptors
 *      - @SendToUser routing
 *      - user destinations (/user/**)
 */
@Component
public class UserPrincipalHandshakeHandler extends DefaultHandshakeHandler {

    /**
     * Called once during the HTTP-to-WebSocket handshake.
     * Returns a Principal whose name matches the authenticated user.
     *
     * If the username cannot be resolved, returning null leaves the session unauthenticated.
     */
    @Override
    protected Principal determineUser(@NonNull ServerHttpRequest request,
                                      @NonNull WebSocketHandler wsHandler,
                                      @NonNull Map<String, Object> attributes) {
        // Must match the key used by JwtHandshakeInterceptor
        String user = (String) attributes.get("username");

        if (user == null || user.isBlank()) {
            return null;
        }

        // Minimal Principal implementation: name only.
        return () -> user;
    }
}
