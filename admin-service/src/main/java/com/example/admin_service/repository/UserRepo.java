package com.example.admin_service.repository;

import java.util.List;

import org.springframework.data.mongodb.repository.MongoRepository;

import com.example.admin_service.model.User;

public interface UserRepo extends MongoRepository<User, String> {
    List<User> findByUsernameContainingIgnoreCase(String keyword);
    boolean existsByUsername(String username);
}
