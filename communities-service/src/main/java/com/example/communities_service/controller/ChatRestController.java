package com.example.communities_service.controller;

import com.example.communities_service.ChatHistoryService;
import com.example.communities_service.model.ChatMessage;
import com.example.communities_service.model.RoomMember;
import com.example.communities_service.repository.RoomMemberRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.time.Instant;
import java.util.List;

@RestController
@RequestMapping("/api/chat")
public class ChatRestController {

    private final ChatHistoryService chatHistory;
    private final RoomMemberRepository roomMemberRepository;

    public ChatRestController(ChatHistoryService chatHistory,
                              RoomMemberRepository roomMemberRepository) {
        this.chatHistory = chatHistory;
        this.roomMemberRepository = roomMemberRepository;
    }

    @GetMapping("/{roomId}/history")
    public List<ChatMessage> history(@PathVariable String roomId,
                                     @RequestParam(name = "limit", defaultValue = "50") int limit,
                                     Principal principal) {

        // History endpoint must not leak room content to anonymous callers.
        if (principal == null) throw new AccessDeniedException("Unauthenticated");

        // Authorization bound to room membership:
        // users may only read messages for rooms they have joined.
        RoomMember member = roomMemberRepository
                .findByRoomIdAndUsername(roomId, principal.getName())
                .orElseThrow(() -> new AccessDeniedException("Not a member of this room"));

        // Privacy rule: return messages only from the time the user joined onward. 
        Instant since = member.getJoinedAt();

        // Bound the limit to reduce abuse (large downloads) and accidental heavy queries.
        return chatHistory.findMessagesAfter(roomId, since, Math.max(1, Math.min(200, limit)));
    }

    // Returns a controlled 403 message rather than a default HTML error page.
    @ExceptionHandler(AccessDeniedException.class)
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public String handle403(AccessDeniedException ex) {
        return ex.getMessage();
    }
}
