package com.jwtsecurity.security.controller;

import com.jwtsecurity.security.config.TokenBlacklistService;
import com.jwtsecurity.security.dtos.LoginRequest;
import com.jwtsecurity.security.dtos.RegisterRequest;
import com.jwtsecurity.security.model.User;
import com.jwtsecurity.security.repository.UserRepository;
import com.jwtsecurity.security.config.JwtService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthenticationController {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final TokenBlacklistService tokenBlacklistService;

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequest request) {
        if (userRepository.findByEmail(request.getEmail()).isPresent()) {
            return ResponseEntity.badRequest().body("Email already exists");
        }

        User user = new User();
        user.setUsername(request.getUsername());
        user.setEmail(request.getEmail());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole("ROLE_" + request.getRole().toUpperCase()); // USER or ADMIN

        userRepository.save(user);

        return ResponseEntity.ok("User registered successfully");
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow();

        String jwt = jwtService.generateToken(user);

        return ResponseEntity.ok(Map.of(
                "token", jwt,
                "username", user.getUsername(),
                "role", user.getRole()
        ));
    }


    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request){

        final  String authHeader=request.getHeader("Authorization");

        if(authHeader !=null && authHeader.startsWith("Bearer ")) {
            String jwt = authHeader.substring(7);
            tokenBlacklistService.blacklistToken(jwt);

        }

         return ResponseEntity.ok(Map.of("message","logged out successfully !" ));
    }
}

// DTOs
//record LoginRequest(String username, String password) {}
//record RegisterRequest(String username, String email, String password, String role) {}