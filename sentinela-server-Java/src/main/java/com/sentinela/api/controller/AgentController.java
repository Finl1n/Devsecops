package com.sentinela.api;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/agents")
public class AgentController {
    private final SentinelaService service;

    public AgentController(SentinelaService service) {
        this.service = service;
    }

    @PostMapping("/register")
    public ResponseEntity<AgentRegistrationResponse> register(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestBody AgentRegistrationRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED).body(service.registerAgent(request, authorization));
    }

    @GetMapping
    public List<AgentResponse> agents(@RequestHeader(value = "Authorization", required = false) String authorization) {
        return service.listAgents(authorization);
    }

    @GetMapping("/{id}/status")
    public AgentResponse agentStatus(@PathVariable String id) {
        return service.agentStatus(id);
    }
}
