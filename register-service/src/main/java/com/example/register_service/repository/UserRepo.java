package com.example.register_service.repository;

import org.springframework.data.mongodb.repository.MongoRepository;

import com.example.register_service.model.User;

public interface UserRepo extends MongoRepository<User, String> {
	User findByUsername(String userName);
}
