package com.example.register_service.controller;

import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.example.register_service.model.User;
import com.example.register_service.repository.UserRepo;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;

@RestController 
public class RegistrationController {

	@Autowired
	private UserRepo userRepo;


	@Autowired
    private PasswordEncoder passwordEncoder;

	/**
	 * Lightweight endpoint for quick service verification.
	 *
	 * Typical use:
	 * - smoke test during deployment
	 * - basic reachability check via ingress
	 */
	@RequestMapping("/check")
	public String registerUserCheck() {
		return "Registered Check Successfully!";
	}

	/**
	 * Creates a new user account.
	 *
	 * Steps:
	 * 1) Reject duplicate usernames
	 * 2) Hash password with BCrypt via PasswordEncoder
	 * 3) Force a default role to prevent client-side role injection
	 * 4) Persist user via repository
	 *
	 * Security notes:
	 * - Username uniqueness check helps prevent account collisions
	 * - Role assignment stays server-controlled; client input must not pick roles
	 */
	@RequestMapping("/register-user")
	public String registerUser(@RequestBody User user) {
	    // Prevent duplicate accounts using the same username
	    if (userRepo.findByUsername(user.getUsername()) != null) {
	        return "User already exists!";
	    }

	    // Hash password prior to persistence
	    String hashedPassword = passwordEncoder.encode(user.getPassword());
	    user.setPassword(hashedPassword);

	    // Enforce server-side role assignment (prevents privilege escalation)
	    user.setRole("USER"); // default role

	    // Persist user record
	    userRepo.save(user);

	    return "Registered Successfully!";
	}

}
