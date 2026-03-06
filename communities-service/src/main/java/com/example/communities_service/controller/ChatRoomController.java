package com.example.communities_service.controller;

import java.security.Principal;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.messaging.simp.SimpMessagingTemplate;

import java.net.URI;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import com.example.communities_service.ChatHistoryService;
import com.example.communities_service.ChatRoomService;
import com.example.communities_service.model.ChatRoom;
import com.example.communities_service.model.MessageDto;

@Controller
@RequestMapping("/chatroom")
public class ChatRoomController {

    private final ChatRoomService chatRoomService;
    private final ChatHistoryService chatHistoryService;
    private final SimpMessagingTemplate messagingTemplate;

    @Autowired
    public ChatRoomController(ChatRoomService chatRoomService,
                              ChatHistoryService chatHistoryService,
                              SimpMessagingTemplate messagingTemplate) {
        this.chatRoomService = chatRoomService;
        this.chatHistoryService = chatHistoryService;
        this.messagingTemplate = messagingTemplate;
    }

    @GetMapping("/form")
    public String showForm(Model model) {
        model.addAttribute("room", new ChatRoom());
        return "create_chatroom";
    }

    @PostMapping("/create")
    public String createRoom(@ModelAttribute ChatRoom room, Principal principal, Model model) {
        // Ownership/audit: creator identity comes from the authenticated Principal, not from client input.
        chatRoomService.createRoom(room.getName(), principal.getName());

        // UX: the request goes into a pending state; moderators approve separately.
        String message = "Request to create group '" + room.getName() + "' sent. Please wait while we process this request.";
        model.addAttribute("confirmationMessage", message);
        model.addAttribute("room", new ChatRoom());

        return "create_chatroom";
    }

    @GetMapping("/list")
    public String listRooms(Model model, Principal principal) {
        // Role flags are derived from SecurityContext (authorities set by JwtFilter).
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        boolean isAdmin = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(role -> role.equals("ROLE_ADMIN"));

        boolean isModerator = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(role -> role.equals("ROLE_MODERATOR"));

        model.addAttribute("UserName", principal.getName());
        model.addAttribute("isAdmin", isAdmin);
        model.addAttribute("isModerator", isModerator);

        // Users only see approved rooms; pending rooms remain moderator-only.
        var rooms = chatRoomService.getApprovedRooms();

        // Debug output: prints room IDs/names for troubleshooting room navigation.
        for (ChatRoom room : rooms) {
            System.out.println("Room ID: " + room.getId() + ", Name: " + room.getName());
        }

        model.addAttribute("rooms", rooms);
        return "user_group";
    }

    @GetMapping("/requests")
    public String pendingRooms(Model model) {
        // Protected by Spring Security config: only ROLE_MODERATOR can access this route.
        model.addAttribute("pendingRooms", chatRoomService.getPendingRooms());
        return "moderator_requests";
    }

    @PostMapping("/approve/{id}")
    public ResponseEntity<Void> approve(
            @PathVariable String id,
            @RequestHeader(value = "X-Requested-With", required = false) String requestedWith
    ) {
        // State transition: PENDING -> APPROVED
        chatRoomService.approveRoom(id);

        // If called via AJAX, return 200 so the UI can update without full-page navigation.
        if ("XMLHttpRequest".equalsIgnoreCase(requestedWith)) {
            return ResponseEntity.ok().build();
        }

        // Non-AJAX: redirect back to the pending requests view.
        URI location = ServletUriComponentsBuilder
                .fromCurrentContextPath()
                .path("/chatroom/requests")
                .build()
                .toUri();

        HttpHeaders headers = new HttpHeaders();
        headers.setLocation(location);
        return new ResponseEntity<>(headers, HttpStatus.FOUND);
    }

    @PostMapping("/reject/{id}")
    public ResponseEntity<Void> reject(
            @PathVariable String id,
            @RequestHeader(value = "X-Requested-With", required = false) String requestedWith
    ) {
        // State transition: PENDING -> REJECTED (or deletion/archival depending on service logic)
        chatRoomService.rejectRoom(id);

        if ("XMLHttpRequest".equalsIgnoreCase(requestedWith)) {
            return ResponseEntity.ok().build();
        }

        URI location = ServletUriComponentsBuilder
                .fromCurrentContextPath()
                .path("/chatroom/requests")
                .build()
                .toUri();

        HttpHeaders headers = new HttpHeaders();
        headers.setLocation(location);
        return new ResponseEntity<>(headers, HttpStatus.FOUND);
    }

    @GetMapping("/chat/room/{id}")
    public String openChatRoom(@PathVariable String id, Model model, Principal principal) {
        ChatRoom room = chatRoomService.getRoomById(id);

        model.addAttribute("roomId", id);
        model.addAttribute("roomName", room.getName());
        model.addAttribute("username", principal.getName());

        /**
         * Membership tracking:
         * - ensureMembershipAndReturnIsNew(...) registers the user for this room.
         * - When the user joins for the first time, a "joined" event is persisted
         *   and broadcast to the room topic so current members see it in real time.
         *
         */
        boolean firstJoin = chatHistoryService.ensureMembershipAndReturnIsNew(id, principal.getName());

        if (firstJoin) {
            var saved = chatHistoryService.save(
                    id,
                    principal.getName(),
                    principal.getName() + " joined!",
                    "TEXT"
            );

            // Only broadcast the minimum fields needed by the chat UI.
            MessageDto outbound = new MessageDto();
            outbound.setRoomId(saved.getRoomId());
            outbound.setSender(saved.getSender());
            outbound.setContent(saved.getContent());
            outbound.setType(saved.getType());

            messagingTemplate.convertAndSend("/topic/room/" + id, outbound);
        }

        return "chat";
    }
}
