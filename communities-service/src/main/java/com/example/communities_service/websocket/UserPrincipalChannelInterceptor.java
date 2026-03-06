package com.example.communities_service.websocket;

import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Attaches a Principal during the STOMP CONNECT frame.
 *
 * Why this exists:
 *  - Some clients connect through SockJS transports where the WebSocket Principal handling
 *    can behave differently across browsers/proxies.
 *  - This interceptor ensures a consistent Principal for the lifetime of a STOMP session
 *    based on the handshake attribute "username".
 *
 */
@Component
public class UserPrincipalChannelInterceptor implements ChannelInterceptor {

    /**
     * Runs for every inbound STOMP frame.
     * On CONNECT, pulls "username" from the WebSocket session attributes and assigns it to accessor.setUser(...).
     */
    @Override
    public Message<?> preSend(Message<?> message, MessageChannel channel) {
        StompHeaderAccessor accessor = StompHeaderAccessor.wrap(message);

        if (StompCommand.CONNECT.equals(accessor.getCommand())) {
            // Username gets stored during HTTP handshake by JwtHandshakeInterceptor.
            Object u = accessor.getSessionAttributes() != null
                    ? accessor.getSessionAttributes().get("username")
                    : null;

            // Fallback keeps the pipeline stable; security interceptor can still reject anonymous.
            String username = (u instanceof String s && !s.isBlank()) ? s : "anonymous";

            // Attach a per-session Principal so controllers and interceptors see the same identity.
            accessor.setUser(new UsernamePasswordAuthenticationToken(
                    username,
                    null,
                    List.of()
            ));
        }

        return message;
    }
}
