package com.example.communities_service.websocket;

import com.example.communities_service.repository.RoomMemberRepository;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Bucket4j;
import io.github.bucket4j.Refill;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.MessageDeliveryException;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Security + abuse controls for inbound STOMP traffic.
 *
 * Threats addressed:
 *  - Unauthorized room access (SUBSCRIBE to room topic, SEND to room app endpoints)
 *  - Flooding (chat spam / resource exhaustion) via per-user token buckets
 *  - Oversized payloads (memory pressure, log amplification, broker strain)
 *
 * This interceptor runs on the inbound client channel, meaning it sees frames before they reach
 * @MessageMapping handlers or the broker.
 */
@Component
public class StompSecurityInterceptor implements ChannelInterceptor {

    /**
     * Payload cap for SEND frames. Keep small for chat text; bump only when truly needed.
     * For media, prefer out-of-band upload (S3/minio) and send only references over STOMP.
     */
    private static final int MAX_SEND_BYTES = 4 * 1024; // 4KB


    private static final Pattern ROOM_TOPIC =
            Pattern.compile("^/topic/room/(?<id>[^/]+)$");


    private static final Pattern ROOM_APP_SEND =
            Pattern.compile("^/app/(?:chat/)?room/(?<id>[^/]+)/?.*$");

    private final RoomMemberRepository roomMembers;

    /**
     * Per-user buckets stored in memory.
     */
    private final Map<String, Bucket> userBuckets = new ConcurrentHashMap<>();

    public StompSecurityInterceptor(RoomMemberRepository roomMembers) {
        this.roomMembers = roomMembers;
    }

    /**
     * Creates (or returns) the token bucket for a user.
     *
     * Limits:
     *  - 20 messages per 10 seconds (burst control)
     *  - 200 messages per minute (sustained rate control)
     */
    private Bucket bucketFor(String user) {
        return userBuckets.computeIfAbsent(user, u ->
                Bucket4j.builder()
                        .addLimit(Bandwidth.classic(
                                20, Refill.intervally(20, Duration.ofSeconds(10))
                        ))
                        .addLimit(Bandwidth.classic(
                                200, Refill.intervally(200, Duration.ofMinutes(1))
                        ))
                        .build()
        );
    }

    /**
     * Extracts the roomId from a destination string.
     * Returns null when the destination doesn't match the expected room pattern.
     */
    private String roomFromDestination(String dest, boolean topic) {
        Pattern p = topic ? ROOM_TOPIC : ROOM_APP_SEND;
        Matcher m = p.matcher(dest == null ? "" : dest);
        return m.matches() ? m.group("id") : null;
    }

    /**
     * Enforces that a user belongs to the room before allowing an action.
     * Repository call stays small and easy to audit in a thesis write-up.
     */
    private void ensureMember(String roomId, String username, String action) {
        boolean ok = roomMembers.findByRoomIdAndUsername(roomId, username).isPresent();
        if (!ok) {
            throw new MessageDeliveryException(
                    ("Forbidden: user %s not a member of room %s for %s")
                            .formatted(username, roomId, action)
            );
        }
    }

    /**
     * Main enforcement hook for inbound STOMP frames.
     *
     * Policy:
     *  - CONNECT: requires a Principal
     *  - SUBSCRIBE to /topic/room/{id}: requires membership
     *  - SEND to /app/**room/{id}**: requires membership, rate limit, size cap
     */
    @Override
    public Message<?> preSend(Message<?> message, MessageChannel channel) {
        StompHeaderAccessor acc = StompHeaderAccessor.wrap(message);
        StompCommand cmd = acc.getCommand();

        // Non-STOMP messages (or internal frames) pass through.
        if (cmd == null) {
            return message;
        }

        Principal principal = acc.getUser();
        String username = principal != null ? principal.getName() : null;

        switch (cmd) {
            case SUBSCRIBE -> {
                // Destination-based authZ for room broadcasts.
                String dest = acc.getDestination();
                String roomId = roomFromDestination(dest, true);

                if (roomId != null) {
                    if (username == null) {
                        throw new MessageDeliveryException("Unauthenticated SUBSCRIBE");
                    }
                    ensureMember(roomId, username, "SUBSCRIBE " + dest);
                }
            }

            case SEND -> {
                // Block all SEND frames without a Principal.
                if (username == null) {
                    throw new MessageDeliveryException("Unauthenticated SEND");
                }

                // Flood control per user.
                Bucket b = bucketFor(username);
                if (!b.tryConsume(1)) {
                    throw new MessageDeliveryException("Rate limit exceeded. Slow down.");
                }

                // Enforce payload size for common payload types.
                Object payload = message.getPayload();
                int bytes = 0;

                if (payload instanceof byte[] arr) {
                    bytes = arr.length;
                } else if (payload instanceof String s) {
                    bytes = s.getBytes(StandardCharsets.UTF_8).length;
                }

                if (bytes > MAX_SEND_BYTES) {
                    throw new MessageDeliveryException("Message too large (" + bytes + " bytes)");
                }

                // Membership enforcement for room-scoped SEND destinations.
                String dest = Optional.ofNullable(acc.getDestination()).orElse("");
                String roomId = roomFromDestination(dest, false);

                if (roomId != null) {
                    ensureMember(roomId, username, "SEND " + dest);
                }
            }

            case CONNECT -> {
                // CONNECT must carry a Principal from handshake/channel setup.
                if (username == null) {
                    throw new MessageDeliveryException("Unauthenticated CONNECT");
                }
            }

            default -> {
                // DISCONNECT / ACK / NACK etc.: no extra checks here.
            }
        }

        return message;
    }
}
