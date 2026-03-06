package com.example.communities_service.websocket;

import com.example.communities_service.security.JwtService;
import jakarta.servlet.http.Cookie;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.HandshakeInterceptor;

import java.util.Map;

/**
 * Reads a JWT from an HttpOnly cookie during the initial HTTP handshake and extracts a username.
 *
 * Output:
 *  - attributes.put("username", <name>)
 *
 * Consumers:
 *  - UserPrincipalHandshakeHandler reads "username" and builds the Principal
 *  - Optional: UserPrincipalChannelInterceptor reads "username" on STOMP CONNECT
 *
 * Design choice:
 *  - This interceptor allows the handshake to proceed even when the token fails validation.
 *    The inbound STOMP security interceptor then rejects CONNECT/SEND/SUBSCRIBE when needed.
 *  - That separation keeps handshake behavior predictable and pushes policy decisions into one place.
 */
@Component
public class JwtHandshakeInterceptor implements HandshakeInterceptor {

    private final JwtService jwtService;

    @Value("${jwt.cookieName:jwt}")
    private String cookieName;

    public JwtHandshakeInterceptor(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    /**
     * Runs before the WebSocket upgrade completes.
     * Extracts JWT from cookies and stores username into handshake attributes.
     */
    @Override
    public boolean beforeHandshake(ServerHttpRequest request,
                                   ServerHttpResponse response,
                                   WebSocketHandler wsHandler,
                                   Map<String, Object> attributes) {

        // Only Servlet-based requests provide access to HttpServletRequest/cookies.
        if (request instanceof ServletServerHttpRequest servletReq) {
            var httpReq = servletReq.getServletRequest();
            Cookie[] cookies = httpReq.getCookies();

            if (cookies != null) {
                for (Cookie c : cookies) {
                    if (!cookieName.equals(c.getName())) {
                        continue;
                    }

                    try {
                        String username = jwtService.extractUsername(c.getValue());
                        if (username != null && !username.isBlank()) {
                            // Contract: other components expect this exact attribute key.
                            attributes.put("username", username);
                        }
                    } catch (Exception ignored) {
                        // Token invalid/expired: keep attributes clean; later interceptors enforce policy.
                    }
                    break; // cookie matched; stop scanning
                }
            }
        }

        // Always permit the upgrade; enforcement happens on STOMP frames.
        return true;
    }

    /**
     * No post-processing required here.
     */
    @Override
    public void afterHandshake(ServerHttpRequest request,
                               ServerHttpResponse response,
                               WebSocketHandler wsHandler,
                               Exception exception) {
        // Intentionally empty.
    }
}
