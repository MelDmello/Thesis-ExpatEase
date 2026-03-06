package com.example.communities_service.repository;

import com.example.communities_service.model.ChatMessage;
import org.springframework.data.domain.Pageable;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.time.Instant;
import java.util.List;

public interface ChatMessageRepository extends MongoRepository<ChatMessage, String> {
    List<ChatMessage> findByRoomIdAndTsGreaterThanEqualOrderByTsAsc(String roomId, Instant ts, Pageable pageable);
}
