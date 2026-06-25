package com.sentinela.api;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class DashboardController {
    private final SentinelaService service;

    public DashboardController(SentinelaService service) {
        this.service = service;
    }

    @GetMapping("/dashboard/summary")
    public DashboardSummary summary(@RequestHeader(value = "Authorization", required = false) String authorization) {
        return service.summary(authorization);
    }

    @GetMapping("/rules")
    public java.util.List<RuleRecord> rules() {
        return service.rules();
    }

    @GetMapping("/audit/logs")
    public List<AuditRecord> auditLogs(@RequestHeader(value = "Authorization", required = false) String authorization) {
        return service.auditLogs(authorization);
    }

    @GetMapping("/server/public-key")
    public Map<String, String> publicKey() {
        return Map.of("publicKey", service.publicKeyAsString());
    }
}
