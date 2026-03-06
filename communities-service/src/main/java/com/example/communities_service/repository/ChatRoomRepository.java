package com.example.communities_service.repository;

import java.util.List;

import org.springframework.data.mongodb.repository.MongoRepository;

import com.example.communities_service.model.ChatRoom;

public interface ChatRoomRepository extends MongoRepository<ChatRoom, String> {
    List<ChatRoom> findByApprovedTrue();
    List<ChatRoom> findByApprovedFalse();
}
