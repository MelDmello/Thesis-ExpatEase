package com.example.communities_service;

import com.example.communities_service.model.ChatMessage;
import com.example.communities_service.model.RoomMember;
import com.example.communities_service.repository.ChatMessageRepository;
import com.example.communities_service.repository.RoomMemberRepository;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;

@Service
public class ChatHistoryService {

	private final ChatMessageRepository messages;
	private final RoomMemberRepository roomMembers;

	public ChatHistoryService(ChatMessageRepository messages, RoomMemberRepository roomMembers) {
		this.messages = messages;
		this.roomMembers = roomMembers;
	}

	public List<ChatMessage> findMessagesAfter(String roomId, Instant since, int limit) {
		int capped = Math.max(1, Math.min(200, limit)); // safety cap
		Instant start = (since != null) ? since : Instant.EPOCH;
		return messages.findByRoomIdAndTsGreaterThanEqualOrderByTsAsc(roomId, start, PageRequest.of(0, capped));
	}

	/**
	 * Ensure the user is a member of the room.
	 * 
	 * @return true if this call created a new membership (first-ever join), false
	 *         if already a member.
	 */
	public boolean ensureMembershipAndReturnIsNew(String roomId, String username) {
		// Fast path: already present
		if (roomMembers.findByRoomIdAndUsername(roomId, username).isPresent()) {
			return false;
		}
		// Create; unique compound index on (roomId, username) prevents duplicates under
		// race
		try {
			roomMembers.save(new RoomMember(roomId, username, Instant.now()));
			return true;
		} catch (DuplicateKeyException ignored) {
			// Another request created it between check and save
			return false;
		}
	}

	/** Persist a message and return it. */
	public ChatMessage save(String roomId, String sender, String content, String type) {
		ChatMessage m = new ChatMessage();
		m.setRoomId(roomId);
		m.setSender(sender);
		m.setContent(content);
		m.setType(type == null ? "TEXT" : type);
		m.setTs(Instant.now());
		return messages.save(m);
	}
}
