package com.expense.auth.controller;

import com.expense.auth.model.User;
import com.expense.auth.repository.UserRepository;
import com.expense.auth.dto.LoginRequest;
import com.expense.auth.dto.SignupRequest;
import com.expense.auth.dto.AuthResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest loginRequest) {
        try {
            System.out.println("====== Login Process Start ======");
            System.out.println("Request received for username: " + loginRequest.getUsername());
            
            // Check if user exists
            User user = userRepository.findByUsername(loginRequest.getUsername())
                .orElse(null);
            if (user == null) {
                System.out.println("User not found in database: " + loginRequest.getUsername());
                return ResponseEntity.badRequest().body(new AuthResponse("User not found"));
            }
            System.out.println("User found in database: " + loginRequest.getUsername());
            System.out.println("Stored password hash: " + user.getPassword());
            
            try {
                System.out.println("Attempting authentication with provided credentials");
                Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword())
                );
                
                if (authentication != null && authentication.isAuthenticated()) {
                    System.out.println("Authentication successful for user: " + loginRequest.getUsername());
                    return ResponseEntity.ok(new AuthResponse("Login successful"));
                }
                
                System.out.println("Authentication failed - credentials did not match");
                return ResponseEntity.badRequest().body(new AuthResponse("Invalid credentials"));
            } catch (org.springframework.security.authentication.BadCredentialsException e) {
                System.out.println("Bad credentials error: Password does not match");
                return ResponseEntity.badRequest().body(new AuthResponse("Invalid password"));
            } catch (org.springframework.security.core.AuthenticationException e) {
                System.out.println("Authentication error: " + e.getClass().getName());
                System.out.println("Error message: " + e.getMessage());
                return ResponseEntity.badRequest().body(new AuthResponse("Authentication failed: " + e.getMessage()));
            }
        } catch (Exception e) {
            System.out.println("Unexpected error: " + e.getClass().getName());
            System.out.println("Error message: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.badRequest().body(new AuthResponse("Error: " + e.getMessage()));
        } finally {
            System.out.println("====== Login Process End ======");
        }
    }

    @PostMapping("/signup")
    public ResponseEntity<?> signup(@RequestBody SignupRequest signupRequest) {
        if (userRepository.existsByUsername(signupRequest.getUsername())) {
            return ResponseEntity.badRequest().body(new AuthResponse("Username already exists"));
        }

        if (userRepository.existsByEmail(signupRequest.getEmail())) {
            return ResponseEntity.badRequest().body(new AuthResponse("Email already exists"));
        }

        User user = User.builder()
                .username(signupRequest.getUsername())
                .email(signupRequest.getEmail())
                .password(passwordEncoder.encode(signupRequest.getPassword()))
                .build();

        userRepository.save(user);
        return ResponseEntity.ok(new AuthResponse("User registered successfully"));
    }
}