package com.sentinela.api;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class BackupController {
    private final SentinelaService service;

    public BackupController(SentinelaService service) {
        this.service = service;
    }

    @GetMapping("/users/me/backups")
    public Map<String, Object> getBackups(@RequestHeader(value = "Authorization", required = false) String authorization) {
        return Map.of("backups", service.getUserBackups(authorization));
    }

    @PutMapping("/users/me/backups")
    public Map<String, Object> saveBackups(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestBody Map<String, BackupRecord> backups
    ) {
        return Map.of("backups", service.saveUserBackups(authorization, backups));
    }

    @PostMapping("/alerts/{id}/backup")
    public AlertResponse attachBackup(
            @PathVariable String id,
            @RequestBody BackupAttachmentRequest request,
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestHeader(value = "X-Agent-Token", required = false) String agentToken
    ) {
        return service.attachAlertBackup(id, request, authorization, agentToken);
    }
}
