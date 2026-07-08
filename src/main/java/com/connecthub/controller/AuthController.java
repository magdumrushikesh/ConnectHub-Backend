package com.connecthub.controller;

import com.connecthub.model.User;
import com.connecthub.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.AuthorityUtils;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @Autowired
    private UserRepository userRepository;

    @GetMapping("/user")
    public ResponseEntity<?> getCurrentUser(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Not authenticated"));
        }

        String email = null;
        String name = null;
        String picture = null;

        if (authentication instanceof OAuth2AuthenticationToken oauthToken) {
            OAuth2User oauth2User = oauthToken.getPrincipal();
            email = oauth2User.getAttribute("email");
            name = oauth2User.getAttribute("name");
            picture = oauth2User.getAttribute("picture");
        } else if (authentication instanceof UsernamePasswordAuthenticationToken) {
            Object principal = authentication.getPrincipal();
            if (principal instanceof User user) {
                email = user.getEmail();
                name = user.getName();
                picture = user.getPictureUrl();
            }
        }

        if (email == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "User information not found"));
        }

        User user = userRepository.findById(email).orElse(null);
        if (user == null) {
            user = User.builder()
                    .email(email)
                    .name(name != null ? name : "User")
                    .pictureUrl(picture != null ? picture : "https://lh3.googleusercontent.com/a/default-user=s96-c")
                    .createdAt(LocalDateTime.now())
                    .build();
            userRepository.save(user);
        }

        return ResponseEntity.ok(user);
    }

    @PostMapping("/demo")
    public ResponseEntity<?> demoLogin(@RequestBody Map<String, String> request, HttpServletRequest servletRequest) {
        String email = request.getOrDefault("email", "demo.user@connecthub.local");
        String name = request.getOrDefault("name", "Demo User");
        String picture = request.getOrDefault("picture", "https://api.dicebear.com/7.x/adventurer/svg?seed=" + name);

        User demoUser = userRepository.findById(email).orElse(null);
        if (demoUser == null) {
            demoUser = User.builder()
                    .email(email)
                    .name(name)
                    .pictureUrl(picture)
                    .createdAt(LocalDateTime.now())
                    .build();
            userRepository.save(demoUser);
        }

        UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                demoUser, null, AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContextHolder.getContext().setAuthentication(auth);

        HttpSession session = servletRequest.getSession(true);
        session.setAttribute("SPRING_SECURITY_CONTEXT", SecurityContextHolder.getContext());

        return ResponseEntity.ok(demoUser);
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
        return ResponseEntity.ok(Map.of("message", "Logged out successfully"));
    }
}
