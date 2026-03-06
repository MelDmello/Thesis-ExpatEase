package com.example.communities_service.repository;

import com.example.communities_service.model.RoomMember;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface RoomMemberRepository extends MongoRepository<RoomMember, String> {
    Optional<RoomMember> findByRoomIdAndUsername(String roomId, String username);
}
