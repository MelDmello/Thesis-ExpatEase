package com.example.admin_service;

import java.util.List;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import com.example.admin_service.dto.CreateUser;
import com.example.admin_service.dto.UpdateUser;
import com.example.admin_service.model.User;
import com.example.admin_service.repository.UserRepo;

@Service
public class AdminService {

    private final UserRepo userRepository;
    private final PasswordEncoder passwordEncoder;

    public AdminService(UserRepo userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public User createUser(CreateUser req) {
        if (!StringUtils.hasText(req.getUsername()) || !StringUtils.hasText(req.getPassword())) {
            throw new IllegalArgumentException("username and password are required");
        }
        if (userRepository.existsByUsername(req.getUsername())) {
            throw new IllegalArgumentException("username already exists");
        }
        User u = new User();
        u.setUsername(req.getUsername().trim());
        u.setPassword(passwordEncoder.encode(req.getPassword()));
        u.setRole(normalizeRole(req.getRole()));
        return userRepository.save(u);
    }

    public List<User> listUsers(String q) {
        if (StringUtils.hasText(q)) {
            return userRepository.findByUsernameContainingIgnoreCase(q.trim());
        }
        return userRepository.findAll();
    }

    public void deleteUser(String id) {
        userRepository.deleteById(id);
    }

    public User updateUser(String id, UpdateUser req) {
        User u = userRepository.findById(id).orElseThrow();
        if (StringUtils.hasText(req.getUsername())) {
            u.setUsername(req.getUsername().trim());
        }
        if (StringUtils.hasText(req.getPassword())) {
            u.setPassword(passwordEncoder.encode(req.getPassword()));
        }
        if (StringUtils.hasText(req.getRole())) {
            u.setRole(normalizeRole(req.getRole()));
        }
        return userRepository.save(u);
    }

    private String normalizeRole(String role) {
        if (!StringUtils.hasText(role)) return "USER";
        String r = role.trim().toUpperCase();
        if (r.startsWith("ROLE_")) r = r.substring(5); // strip legacy prefix
        return switch (r) {
            case "ADMIN", "MODERATOR", "USER" -> r;
            default -> "USER";
        };
    }

} 