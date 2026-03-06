package com.example.admin_service.controller;

import java.util.List;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import com.example.admin_service.dto.CreateUser;
import com.example.admin_service.dto.UpdateUser;
import com.example.admin_service.model.User;
import com.example.admin_service.AdminService;

@RestController
@RequestMapping("/admin/api/users")
public class AdminUserApiController {

    private final AdminService adminUserService;

    public AdminUserApiController(AdminService adminUserService) {
        this.adminUserService = adminUserService;
    }

    @GetMapping
    public List<User> list(@RequestParam(value = "q", required = false) String q) {
        return adminUserService.listUsers(q);
    }

    @PostMapping
    public ResponseEntity<User> create(@RequestBody CreateUser req) {
        return ResponseEntity.ok(adminUserService.createUser(req));
    }

    @PutMapping("/{id}")
    public ResponseEntity<User> update(@PathVariable String id, @RequestBody UpdateUser req) {
        return ResponseEntity.ok(adminUserService.updateUser(id, req));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id) {
        adminUserService.deleteUser(id);
        return ResponseEntity.noContent().build();
    }
}
