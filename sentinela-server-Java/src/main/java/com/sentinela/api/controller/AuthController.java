package com.sentinela.api;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;
import java.time.Duration;
import java.time.Instant;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final SentinelaService service;

    public AuthController(SentinelaService service) {
        this.service = service;
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody LoginRequest request) {
        return sessionPayload(service.loginHuman(request));
    }

    @PostMapping("/register")
    public Map<String, Object> register(@RequestBody RegisterRequest request) {
        return sessionPayload(service.registerHuman(request));
    }

    @PostMapping("/refresh")
    public Map<String, Object> refreshHuman(@RequestBody RefreshRequest request) {
        return sessionPayload(service.refreshHuman(request));
    }

    @PostMapping("/token")
    public Map<String, Object> loginAgent(@RequestBody AgentAuthRequest request) {
        return agentPayload(service.loginAgent(request));
    }

    @GetMapping("/me")
    public Map<String, Object> me(@RequestHeader(value = "Authorization", required = false) String authorization) {
        return sessionPayload(service.me(authorization));
    }

    private static Map<String, Object> sessionPayload(SessionResponse response) {
        Map<String, Object> payload = new LinkedHashMap<>();
        int expiresIn = 0;
        try {
            expiresIn = (int) Math.max(0, Duration.between(Instant.now(), Instant.parse(response.expiresAt())).getSeconds());
        } catch (Exception ignored) {
            expiresIn = 0;
        }
        payload.put("username", response.username());
        payload.put("accessToken", response.accessToken());
        payload.put("refreshToken", response.refreshToken());
        payload.put("expiresAt", response.expiresAt());
        payload.put("loggedIn", response.loggedIn());
        payload.put("access_token", response.accessToken());
        payload.put("refresh_token", response.refreshToken());
        payload.put("expires_in", expiresIn);
        return payload;
    }

    private static Map<String, Object> agentPayload(AgentAuthResponse response) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("accessToken", response.accessToken());
        payload.put("refreshToken", response.refreshToken());
        payload.put("access_token", response.accessToken());
        payload.put("refresh_token", response.refreshToken());
        payload.put("expires_in", response.expiresIn());
        payload.put("agentId", response.agentId());
        payload.put("agent_id", response.agentId());
        return payload;
    }
}
