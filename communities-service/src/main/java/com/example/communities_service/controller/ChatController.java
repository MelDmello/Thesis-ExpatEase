package com.example.communities_service.controller;

import com.example.communities_service.ChatHistoryService;
import org.springframework.messaging.handler.annotation.DestinationVariable;
import org.springframework.messaging.handler.annotation.MessageMapping;
import org.springframework.messaging.handler.annotation.Payload;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Controller;

import java.security.Principal;

/**
 * STOMP message flow:
 *
 * Client SEND → /app/room/{roomId} Client SUB → /topic/room/{roomId}
 *
 * Security enforcement (membership, rate limiting, etc.) is handled earlier in
 * the inbound channel interceptor.
 */
@Controller
public class ChatController {

	private final SimpMessagingTemplate broker;
	private final ChatHistoryService history;

	public ChatController(SimpMessagingTemplate broker, ChatHistoryService history) {
		this.broker = broker;
		this.history = history;
	}

	/**
	 * Handles inbound STOMP SEND frames for a specific room.
	 *
	 * Assumptions: - Authentication already established during WebSocket CONNECT. -
	 * Membership validation already enforced by StompSecurityInterceptor.
	 *
	 * This method focuses only on: - Sanitizing input - Persisting the message -
	 * Broadcasting to room subscribers
	 */
	@MessageMapping("/room/{roomId}")
	public void handleRoomMessage(@DestinationVariable String roomId, @Payload ChatMessagePayload payload,
			Principal principal) {

		// Principal comes from the WebSocket authentication layer.
		final String username = (principal != null && principal.getName() != null && !principal.getName().isBlank())
				? principal.getName()
				: "anonymous";

		// Basic normalization to prevent blank message spam.
		final String content = payload.getContent() == null ? "" : payload.getContent().trim();
		if (content.isEmpty()) {
			return;
		}

		// Default message type when not explicitly provided.
		final String type = (payload.getType() == null || payload.getType().isBlank()) ? "TEXT" : payload.getType();

		// Persist before broadcasting to ensure durability and ordering consistency.
		history.save(roomId, username, content, type);

		// Fan-out via broker to all clients subscribed to the room topic.
		OutboundChatMessage outbound = new OutboundChatMessage(roomId, username, content, type);

		broker.convertAndSend("/topic/room/" + roomId, outbound);
	}

	// --- DTOs for inbound/outbound ---

	/**
	 * Payload received from the client. Content validation happens server-side
	 * before persistence.
	 */
	public static final class ChatMessagePayload {
		private String content;
		private String type;

		public ChatMessagePayload() {
		}

		public ChatMessagePayload(String content, String type) {
			this.content = content;
			this.type = type;
		}

		public String getContent() {
			return content;
		}

		public void setContent(String content) {
			this.content = content;
		}

		public String getType() {
			return type;
		}

		public void setType(String type) {
			this.type = type;
		}
	}

	/**
	 * Outbound message shape sent to subscribers. Only necessary fields are exposed
	 * to the client.
	 */
	public static final class OutboundChatMessage {
		private String roomId;
		private String sender;
		private String content;
		private String type;

		public OutboundChatMessage() {
		}

		public OutboundChatMessage(String roomId, String sender, String content, String type) {
			this.roomId = roomId;
			this.sender = sender;
			this.content = content;
			this.type = type;
		}

		public String getRoomId() {
			return roomId;
		}

		public void setRoomId(String roomId) {
			this.roomId = roomId;
		}

		public String getSender() {
			return sender;
		}

		public void setSender(String sender) {
			this.sender = sender;
		}

		public String getContent() {
			return content;
		}

		public void setContent(String content) {
			this.content = content;
		}

		public String getType() {
			return type;
		}

		public void setType(String type) {
			this.type = type;
		}
	}
}
