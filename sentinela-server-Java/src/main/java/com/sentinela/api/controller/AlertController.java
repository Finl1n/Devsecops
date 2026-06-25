package com.sentinela.api;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class AlertController {
    private final SentinelaService service;

    public AlertController(SentinelaService service) {
        this.service = service;
    }

    @GetMapping("/alerts")
    public Map<String, Object> alerts(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String status,
            @RequestParam(value = "rule_id", required = false) String ruleId
    ) {
        return service.paginatedAlerts(authorization, severity, status, ruleId, page, size);
    }

    @PostMapping("/alerts")
    public AlertResponse createAlert(
            @RequestBody AlertEnvelopeRequest request,
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestHeader(value = "X-Agent-Token", required = false) String agentToken
    ) {
        return service.ingestAlert(request, authorization, agentToken);
    }

    @PutMapping("/alerts/{id}")
    public AlertResponse updateAlert(
            @PathVariable String id,
            @RequestBody AlertUpdateRequest request,
            @RequestHeader(value = "Authorization", required = false) String authorization
    ) {
        String actor = authorization == null ? "dashboard" : authorization.replaceFirst("(?i)^Bearer\\s+", "");
        return service.updateAlert(id, request, actor);
    }

    @PostMapping("/stream/alerts/ticket")
    public Map<String, Object> ticket(@RequestHeader(value = "Authorization", required = false) String authorization) {
        return service.issueAlertStreamTicket(authorization);
    }

    @GetMapping(value = "/stream/alerts", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter stream(
            @RequestParam(value = "stream_token", required = false) String streamToken,
            @RequestParam(value = "access_token", required = false) String accessToken
    ) {
        if (streamToken != null && !streamToken.isBlank()) {
            return service.subscribeAlertStream(streamToken);
        }
        return service.subscribeAlertStream(accessToken == null ? null : "Bearer " + accessToken);
    }
}
