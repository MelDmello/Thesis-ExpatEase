package com.example.communities_service;

import java.time.LocalDateTime;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.example.communities_service.model.ChatRoom;
import com.example.communities_service.repository.ChatRoomRepository;

@Service
public class ChatRoomService {

    private final ChatRoomRepository chatRoomRepository;

    @Autowired
    public ChatRoomService(ChatRoomRepository chatRoomRepository) {
        this.chatRoomRepository = chatRoomRepository;
    }
    
    public ChatRoom getRoomById(String id) {
        return chatRoomRepository.findById(id).orElse(null);
    }


    public ChatRoom createRoom(String name, String createdBy) {
        ChatRoom room = new ChatRoom();
        room.setName(name);
        room.setCreatedBy(createdBy);
        room.setApproved(false);
        room.setCreatedAt(LocalDateTime.now());
        return chatRoomRepository.save(room);
    }

    public List<ChatRoom> getApprovedRooms() {
        return chatRoomRepository.findByApprovedTrue();
    }

    public List<ChatRoom> getPendingRooms() {
        return chatRoomRepository.findByApprovedFalse();
    }

    public void approveRoom(String id) {
        chatRoomRepository.findById(id).ifPresent(room -> {
            room.setApproved(true);
            chatRoomRepository.save(room);
        });
    }

    public void rejectRoom(String id) {
        chatRoomRepository.deleteById(id);
    }
} 