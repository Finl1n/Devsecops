package com.sentinela.api;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Deque;
import java.util.Map;
import java.util.UUID;
import java.util.HashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

@Service
public class SentinelaService {
    private final ObjectMapper mapper;
    private final Map<String, AlertRecord> alertsById = new ConcurrentHashMap<>();
    private final Map<String, AlertRecord> alertsByChecksum = new ConcurrentHashMap<>();
    private final Map<String, AgentRecord> agentsById = new ConcurrentHashMap<>();
    private final Map<String, AgentRecord> agentsByToken = new ConcurrentHashMap<>();
    private final Map<String, RuleRecord> rulesById = new ConcurrentHashMap<>();
    private final List<AuditRecord> auditLogs = new CopyOnWriteArrayList<>();
    private final Map<String, SessionRecord> sessionsByAccess = new ConcurrentHashMap<>();
    private final Map<String, SessionRecord> sessionsByRefresh = new ConcurrentHashMap<>();
    private final Map<String, StreamTicketRecord> streamTicketsByToken = new ConcurrentHashMap<>();
    private final Map<String, StoredUserRecord> usersByUsername = new ConcurrentHashMap<>();
    private final Map<String, Map<String, BackupRecord>> backupsByUsername = new ConcurrentHashMap<>();
    private final Map<String, String> activeWorkspaceByUsername = new ConcurrentHashMap<>();
    private final Map<String, Deque<Long>> alertRateBuckets = new ConcurrentHashMap<>();
    private final Deque<Long> recentDetectionLatenciesMs = new ConcurrentLinkedDeque<>();
    private final List<SseEmitter> alertStreamEmitters = new CopyOnWriteArrayList<>();
    private final AtomicInteger alertSequence = new AtomicInteger(11);
    private final ExecutorService asyncAlertIoExecutor;
    private final Path userStorePath;
    private final Path backupStorePath;
    private final Path alertStorePath;
    private final Path workspaceBindingStorePath;
    private final long sessionTtlSeconds;
    private final long alertRateWindowMs;
    private final int alertRateMaxRequests;

    private final KeyPair rsaKeyPair;
    private final String hmacSecret;

    public SentinelaService(
            ObjectMapper mapper,
            @Value("${sentinela.hmac-secret:}") String configuredSecret,
            @Value("${sentinela.session-ttl-seconds:1800}") long sessionTtlSeconds,
            @Value("${sentinela.alert-rate-window-ms:1000}") long alertRateWindowMs,
            @Value("${sentinela.alert-rate-max-requests:20}") int alertRateMaxRequests,
            @Value("${sentinela.user-store:data/users.json}") String userStoreFile,
            @Value("${sentinela.backup-store:data/backups.json}") String backupStoreFile,
            @Value("${sentinela.alert-store:data/alerts.json}") String alertStoreFile,
            @Value("${sentinela.workspace-binding-store:data/workspaces.json}") String workspaceBindingStoreFile
    ) {
        this.mapper = mapper;
        this.hmacSecret = configuredSecret == null || configuredSecret.isBlank()
                ? randomSecretHex(64)
                : configuredSecret.trim();
        this.userStorePath = Paths.get(userStoreFile);
        this.backupStorePath = Paths.get(backupStoreFile);
        this.alertStorePath = Paths.get(alertStoreFile);
        this.workspaceBindingStorePath = Paths.get(workspaceBindingStoreFile);
        this.sessionTtlSeconds = Math.max(60, sessionTtlSeconds);
        this.alertRateWindowMs = Math.max(250, alertRateWindowMs);
        this.alertRateMaxRequests = Math.max(1, alertRateMaxRequests);
        this.asyncAlertIoExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread thread = new Thread(r, "sentinela-alert-io");
            thread.setDaemon(true);
            return thread;
        });
        this.rsaKeyPair = createKeyPair();
    }

    @PostConstruct
    void seed() {
        loadUsers();
        loadBackups();
        loadWorkspaceBindings();
        boolean loadedAlerts = loadAlerts();
        seedRules();
        seedAgents();
        if (!loadedAlerts) {
            seedAlerts();
            persistAlerts();
        }
        seedAudit();
    }

    public String publicKeyPem() {
        return toPem(rsaKeyPair.getPublic());
    }

    public String hmacSecret() {
        return hmacSecret;
    }

    public AgentRegistrationResponse registerAgent(AgentRegistrationRequest request, String bearerToken) {
        String env = normalizeEnvironment(request.environment());
        String name = clean(request.name(), "agent");
        String workspaceKey = workspaceKey(request.watchPaths());
        String workspaceRoot = clean(request.watchPaths(), "");
        String agentId = "agent-" + env.toLowerCase(Locale.ROOT) + "-" + shortId();
        String agentToken = UUID.randomUUID().toString();
        String ownerUsername = clean(resolveHumanUsername(bearerToken), "");
        if (ownerUsername.isBlank()) {
            ownerUsername = clean(request.ownerUsername(), "");
        }
        if (ownerUsername.isBlank()) {
            ownerUsername = clean(resolveHumanUsername(request.ownerAccessToken()), "");
        }

        if (!ownerUsername.isBlank() && !workspaceKey.isBlank()) {
            activeWorkspaceByUsername.put(ownerUsername, workspaceKey);
            persistWorkspaceBindings();
            rebindWorkspaceOwnership(ownerUsername, workspaceKey, workspaceRoot);
        }

        AgentRecord agent = new AgentRecord(
                agentId,
                env,
                name,
                true,
                0.6,
                0,
                nowIso(),
                agentToken,
                ownerUsername,
                workspaceKey
        );
        agentsById.put(agent.agentId(), agent);
        agentsByToken.put(agent.agentToken(), agent);

        audit("AGENT_REGISTERED", agentId, name, "127.0.0.1");

        return new AgentRegistrationResponse(
                agentId,
                agentToken,
                publicKeyPem(),
                hmacSecret(),
                ownerUsername,
                workspaceKey,
                100,
                nowIso()
        );
    }

    public SessionResponse loginHuman(LoginRequest request) {
        String username = normalizeUsername(request.username());
        String password = clean(request.password(), "");
        if (username.isBlank() || password.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Informe usuario e senha");
        }

        StoredUserRecord user = usersByUsername.get(username);
        if (user == null || !user.passwordHash().equals(hashPassword(password, user.passwordSalt()))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Credenciais invalidas");
        }

        SessionRecord session = issueSession(username, null, false);
        audit("USER_LOGIN", "session", username, "127.0.0.1");
        return session.toResponse();
    }

    public SessionResponse registerHuman(RegisterRequest request) {
        String username = normalizeUsername(request.username());
        String password = clean(request.password(), "");
        if (username.isBlank() || password.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Informe usuario e senha");
        }
        if (password.length() < 6) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "A senha deve ter ao menos 6 caracteres");
        }
        if (usersByUsername.containsKey(username)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Usuario ja cadastrado");
        }

        String salt = randomSecretHex(16);
        StoredUserRecord user = new StoredUserRecord(
                username,
                salt,
                hashPassword(password, salt),
                nowIso()
        );
        usersByUsername.put(username, user);
        persistUsers();

        audit("USER_REGISTERED", "session", username, "127.0.0.1");
        return issueSession(username, null, false).toResponse();
    }

    public AgentAuthResponse loginAgent(AgentAuthRequest request) {
        String agentId = clean(request.agentId(), "");
        String agentToken = clean(request.agentToken(), "");

        AgentRecord agent = agentsById.get(agentId);
        if (agent == null || !agent.active() || !agent.agentToken().equals(agentToken)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agente invalido");
        }

        SessionRecord session = issueSession(agentId, agentId, true);
        AgentRecord updated = agent.withLastSeen(nowIso());
        agentsById.put(updated.agentId(), updated);
        agentsByToken.put(updated.agentToken(), updated);
        return new AgentAuthResponse(session.accessToken(), session.refreshToken(), (int) sessionTtlSeconds, agentId);
    }

    public SessionResponse refreshHuman(RefreshRequest request) {
        return refreshSession(clean(request.refreshToken(), ""));
    }

    public AgentAuthResponse refreshAgent(RefreshRequest request) {
        SessionResponse refreshed = refreshSession(clean(request.refreshToken(), ""));
        SessionRecord session = sessionsByAccess.get(refreshed.accessToken());
        return new AgentAuthResponse(refreshed.accessToken(), refreshed.refreshToken(), (int) sessionTtlSeconds, session.subject());
    }

    public SessionResponse me(String bearerToken) {
        SessionRecord session = sessionFromBearer(bearerToken);
        return session.toResponse();
    }

    public Map<String, BackupRecord> getUserBackups(String bearerToken) {
        SessionRecord session = sessionFromBearer(bearerToken);
        if (session.agentSession()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Agentes nao possuem backups de usuario");
        }
        return copyBackupStore(backupsByUsername.getOrDefault(session.subject(), Map.of()));
    }

    public Map<String, BackupRecord> saveUserBackups(String bearerToken, Map<String, BackupRecord> backups) {
        SessionRecord session = sessionFromBearer(bearerToken);
        if (session.agentSession()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Agentes nao possuem backups de usuario");
        }

        Map<String, BackupRecord> normalized = normalizeBackupStore(backups);
        backupsByUsername.put(session.subject(), new ConcurrentHashMap<>(normalized));
        persistBackups();
        audit("BACKUPS_SAVED", session.subject(), session.subject(), "127.0.0.1");
        return copyBackupStore(normalized);
    }

    public AlertResponse attachAlertBackup(String alertId, BackupAttachmentRequest request, String bearerToken, String agentTokenHeader) {
        SessionRecord session = sessionFromBearer(bearerToken);
        if (!session.agentSession()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Apenas agentes podem anexar snapshots");
        }
        AgentRecord agent = agentsById.get(session.subject());
        if (agent == null || !agent.agentToken().equals(agentTokenHeader)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token do agente invalido");
        }

        AlertRecord current = alertsById.get(alertId);
        if (current == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Alerta nao encontrado");
        }

        AlertRecord updated = current.withBackupDetails(
                Boolean.TRUE.equals(request.backupCreated()),
                clean(request.backupPath(), ""),
                request.backupContent() == null ? "" : request.backupContent()
        );
        alertsById.put(alertId, updated);
        alertsByChecksum.put(updated.checksum(), updated);
        persistAlerts();
        audit("ALERT_BACKUP_ATTACHED", alertId, session.subject(), "127.0.0.1");
        broadcastAlertEvent("ALERT_BACKUP_ATTACHED", alertId);
        return updated.toResponse();
    }

    public AlertResponse ingestAlert(AlertEnvelopeRequest request, String bearerToken, String agentTokenHeader) {
        SessionRecord session = sessionFromBearer(bearerToken);
        if (session.agentSession() && agentTokenHeader != null && !agentTokenHeader.isBlank()) {
            AgentRecord agent = agentsById.get(session.subject());
            if (agent == null || !agent.agentToken().equals(agentTokenHeader)) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token do agente invalido");
            }
        }

        if (!allowAlertRequest(session.subject())) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Muitas requisicoes do agente");
        }

        long startedAt = System.nanoTime();
        String raw = decryptPayload(request.data());
        verifyChecksum(raw, request.checksum());
        verifyHmac(raw, request.signature());

        Map<String, Object> payload = parseJsonMap(raw);
        String incomingRemediation = clean(stringValue(payload.getOrDefault("remediation", "SCANNED")), "SCANNED");
        String incomingActor = clean(stringValue(payload.getOrDefault("remediation_actor", "none")), "none");
        boolean incomingBackupCreated = Boolean.parseBoolean(stringValue(payload.getOrDefault("backup_created", false)));
        String incomingBackupPath = clean(stringValue(payload.getOrDefault("backup_path", "")), "");
        String incomingBackupContent = stringValue(payload.getOrDefault("backup_content", ""));

        if (alertsByChecksum.containsKey(request.checksum())) {
            AlertRecord existing = alertsByChecksum.get(request.checksum());
            if ("REMEDIATED".equalsIgnoreCase(incomingRemediation) && !"REMEDIATED".equalsIgnoreCase(existing.remediation())) {
                AlertRecord updated = existing.withRemediation(incomingRemediation, incomingActor, incomingBackupCreated, incomingBackupPath);
                alertsById.put(updated.id(), updated);
                alertsByChecksum.put(updated.checksum(), updated);
                queueAlertWrite(() -> {
                    persistAlerts();
                    broadcastAlertEvent("ALERT_REMEDIATED", updated.id());
                });
                recordDetectionLatency(startedAt);
                return updated.toResponse();
            }

            recordDetectionLatency(startedAt);
            return existing.toResponse();
        }

        String alertId = nextAlertId();
        String ownerUsername = "";
        String workspaceKey = "";
        AgentRecord sourceAgent = agentsById.get(clean(stringValue(payload.getOrDefault("agent_id", request.agentId())), session.subject()));
        if (sourceAgent != null) {
            ownerUsername = clean(sourceAgent.ownerUsername(), "");
            workspaceKey = clean(sourceAgent.workspaceKey(), "");
        }
        if (ownerUsername.isBlank() && !session.agentSession()) {
            ownerUsername = session.subject();
        }
        if (workspaceKey.isBlank() && !ownerUsername.isBlank()) {
            workspaceKey = clean(activeWorkspaceByUsername.getOrDefault(ownerUsername, ""), "");
        }
        AlertRecord alert = new AlertRecord(
                alertId,
                clean(stringValue(payload.getOrDefault("severity", request.severity())), "LOW"),
                clean(stringValue(payload.getOrDefault("rule_id", request.ruleId())), "GENERIC_SECRET_009"),
                clean(stringValue(payload.getOrDefault("secret_preview", "[REDACTED]")), "[REDACTED]"),
                clean(stringValue(payload.getOrDefault("file_path", request.filePath())), "/unknown"),
                clean(stringValue(payload.getOrDefault("agent_id", request.agentId())), session.subject()),
                parseInstant(payload.getOrDefault("event_time", request.eventTime())),
                "OPEN",
                safeInt(payload.getOrDefault("line", 0)),
                request.checksum(),
                raw,
                incomingRemediation,
                incomingActor,
                incomingBackupCreated,
                incomingBackupPath,
                incomingBackupContent,
                ownerUsername.isBlank() ? null : ownerUsername,
                workspaceKey.isBlank() ? null : workspaceKey
        );

        alertsById.put(alert.id(), alert);
        alertsByChecksum.put(alert.checksum(), alert);

        AgentRecord actor = agentsById.get(alert.agentId());
        if (actor != null) {
            AgentRecord updated = actor.withLastSeen(nowIso());
            agentsById.put(updated.agentId(), updated);
            agentsByToken.put(updated.agentToken(), updated);
        }

        audit("ALERT_CREATED", alert.id(), session.subject(), "127.0.0.1");
        queueAlertWrite(() -> {
            persistAlerts();
            broadcastAlertEvent("ALERT_CREATED", alert.id());
        });
        recordDetectionLatency(startedAt);
        return alert.toResponse();
    }

    public List<AlertResponse> listAlerts(String bearerToken, String severity, String status, String ruleId, int page, int size) {
        SessionRecord session = safeSessionFromBearer(bearerToken);
        List<AlertRecord> filtered = new ArrayList<>(scopeAlerts(session));
        filtered.sort((a, b) -> b.eventTime().compareTo(a.eventTime()));
        if (severity != null && !severity.isBlank()) {
            filtered.removeIf(a -> !a.severity().equalsIgnoreCase(severity));
        }
        if (status != null && !status.isBlank()) {
            filtered.removeIf(a -> !a.status().equalsIgnoreCase(status));
        }
        if (ruleId != null && !ruleId.isBlank()) {
            filtered.removeIf(a -> !a.ruleId().equalsIgnoreCase(ruleId));
        }
        int from = Math.max(0, page * size);
        int to = Math.min(filtered.size(), from + size);
        if (from >= filtered.size()) {
            return List.of();
        }
        return filtered.subList(from, to).stream().map(AlertRecord::toResponse).toList();
    }

    public Map<String, Object> paginatedAlerts(String bearerToken, String severity, String status, String ruleId, int page, int size) {
        SessionRecord session = safeSessionFromBearer(bearerToken);
        List<AlertRecord> scoped = scopeAlerts(session);
        List<AlertResponse> content = scoped.stream()
                .sorted((a, b) -> b.eventTime().compareTo(a.eventTime()))
                .filter(a -> severity == null || severity.isBlank() || a.severity().equalsIgnoreCase(severity))
                .filter(a -> status == null || status.isBlank() || a.status().equalsIgnoreCase(status))
                .filter(a -> ruleId == null || ruleId.isBlank() || a.ruleId().equalsIgnoreCase(ruleId))
                .skip((long) Math.max(0, page) * Math.max(1, size))
                .limit(Math.max(1, size))
                .map(AlertRecord::toResponse)
                .toList();
        long total = scoped.size();
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("content", content);
        response.put("page", page);
        response.put("size", size);
        response.put("totalElements", total);
        response.put("totalPages", Math.max(1, (int) Math.ceil((double) total / Math.max(1, size))));
        return response;
    }

    public AlertResponse updateAlert(String alertId, AlertUpdateRequest request, String actor) {
        AlertRecord current = alertsById.get(alertId);
        if (current == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Alerta nao encontrado");
        }
        String status = normalizeAlertStatus(request.status());
        AlertRecord updated = current.withStatus(status, clean(request.resolutionNote(), ""));
        alertsById.put(alertId, updated);
        alertsByChecksum.put(updated.checksum(), updated);
        persistAlerts();
        audit("RESOLVED".equals(status) ? "ALERT_RESOLVED" : "ALERT_IGNORED", alertId, actor, "127.0.0.1");
        broadcastAlertEvent("RESOLVED".equals(status) ? "ALERT_RESOLVED" : "ALERT_IGNORED", alertId);
        return updated.toResponse();
    }

    public DashboardSummary summary(String bearerToken) {
        SessionRecord session = safeSessionFromBearer(bearerToken);
        List<AlertRecord> scopedAlerts = scopeAlerts(session);
        List<AgentRecord> scopedAgents = scopeAgents(session);
        long critical = scopedAlerts.stream().filter(a -> "CRITICAL".equals(a.severity())).count();
        long high = scopedAlerts.stream().filter(a -> "HIGH".equals(a.severity())).count();
        long medium = scopedAlerts.stream().filter(a -> "MEDIUM".equals(a.severity())).count();
        long low = scopedAlerts.stream().filter(a -> "LOW".equals(a.severity())).count();
        long online = scopedAgents.stream().filter(AgentRecord::active).count();
        long open = scopedAlerts.stream().filter(a -> "OPEN".equals(a.status())).count();
        long resolved = scopedAlerts.stream().filter(a -> "RESOLVED".equals(a.status())).count();
        long ignored = scopedAlerts.stream().filter(a -> "IGNORED".equals(a.status())).count();
        double avgCpu = scopedAgents.stream().mapToDouble(AgentRecord::cpuUsagePct).average().orElse(0);
        int total = scopedAlerts.size();
        double falsePositivePct = total == 0 ? 0 : Math.max(1.4, (ignored * 100.0) / total);
        int avgDetectionMs = detectionLatencyAverageMs();
        return new DashboardSummary(
                total,
                (int) online,
                scopedAgents.size(),
                (int) open,
                (int) resolved,
                (int) ignored,
                avgDetectionMs,
                round1(falsePositivePct),
                round1(avgCpu),
                Map.of(
                        "CRITICAL", (int) critical,
                        "HIGH", (int) high,
                        "MEDIUM", (int) medium,
                        "LOW", (int) low
                )
        );
    }

    public List<AgentResponse> listAgents(String bearerToken) {
        SessionRecord session = safeSessionFromBearer(bearerToken);
        return scopeAgents(session).stream().map(AgentRecord::toResponse).toList();
    }

    public AgentResponse agentStatus(String agentId) {
        AgentRecord agent = agentsById.get(agentId);
        if (agent == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Agente nao encontrado");
        }
        return agent.toResponse();
    }

    public List<RuleRecord> rules() {
        return rulesById.values().stream().sorted((a, b) -> a.id().compareTo(b.id())).toList();
    }

    public List<AuditRecord> auditLogs(String bearerToken) {
        SessionRecord session = safeSessionFromBearer(bearerToken);
        if (session == null || session.agentSession()) {
            return List.copyOf(auditLogs);
        }

        String owner = session.subject();
        java.util.Set<String> ownedAlertIds = scopeAlerts(session).stream().map(AlertRecord::id).collect(java.util.stream.Collectors.toSet());
        java.util.Set<String> ownedAgentIds = scopeAgents(session).stream().map(AgentRecord::agentId).collect(java.util.stream.Collectors.toSet());
        return auditLogs.stream()
                .filter(entry -> owner.equalsIgnoreCase(clean(entry.actor(), "")) || "session".equalsIgnoreCase(clean(entry.resource(), "")) || ownedAlertIds.contains(entry.resource()) || ownedAgentIds.contains(entry.resource()))
                .toList();
    }

    public String publicKeyAsString() {
        return publicKeyPem();
    }

    public Map<String, Object> issueAlertStreamTicket(String bearerToken) {
        cleanupExpiredStreamTickets();
        SessionRecord session = sessionFromBearer(bearerToken);
        String token = UUID.randomUUID().toString();
        Instant expiresAt = Instant.now().plusSeconds(90);
        streamTicketsByToken.put(token, new StreamTicketRecord(session.accessToken(), session.agentSession(), expiresAt));
        return Map.of(
                "streamToken", token,
                "stream_token", token,
                "expiresAt", expiresAt.toString(),
                "expires_at", expiresAt.toString()
        );
    }

    public SseEmitter subscribeAlertStream(String bearerOrStreamToken) {
        SessionRecord session = resolveStreamSession(bearerOrStreamToken);
        if (session == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token invalido");
        }

        SseEmitter emitter = new SseEmitter(0L);
        alertStreamEmitters.add(emitter);

        emitter.onCompletion(() -> alertStreamEmitters.remove(emitter));
        emitter.onTimeout(() -> {
            alertStreamEmitters.remove(emitter);
            try {
                emitter.complete();
            } catch (Exception ignored) {
                // Ignore completion errors.
            }
        });
        emitter.onError(error -> alertStreamEmitters.remove(emitter));

        try {
            emitter.send(SseEmitter.event()
                    .name("connected")
                    .data(Map.of("type", "connected", "timestamp", nowIso())));
        } catch (Exception ex) {
            alertStreamEmitters.remove(emitter);
            try {
                emitter.completeWithError(ex);
            } catch (Exception ignored) {
                // Ignore completion errors.
            }
        }

        return emitter;
    }

    private void broadcastAlertEvent(String eventType, String resourceId) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("type", eventType);
        payload.put("resourceId", resourceId);
        payload.put("timestamp", nowIso());

        for (SseEmitter emitter : List.copyOf(alertStreamEmitters)) {
            try {
                emitter.send(SseEmitter.event().name("alert").data(payload));
            } catch (Exception ex) {
                alertStreamEmitters.remove(emitter);
                try {
                    emitter.complete();
                } catch (Exception ignored) {
                    // Ignore completion errors.
                }
            }
        }
    }

    private void loadUsers() {
        try {
            Path parent = userStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            if (!Files.exists(userStorePath)) {
                persistUsers();
                return;
            }

            List<StoredUserRecord> users = mapper.readValue(
                    Files.readString(userStorePath),
                    new TypeReference<List<StoredUserRecord>>() {}
            );
            usersByUsername.clear();
            for (StoredUserRecord user : users) {
                String username = normalizeUsername(user.username());
                usersByUsername.put(username, user.withUsername(username));
            }
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel carregar usuarios", e);
        }
    }

    private synchronized void persistUsers() {
        try {
            Path parent = userStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            mapper.writerWithDefaultPrettyPrinter().writeValue(userStorePath.toFile(), new ArrayList<>(usersByUsername.values()));
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel salvar usuarios", e);
        }
    }

    private void loadBackups() {
        try {
            Path parent = backupStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            if (!Files.exists(backupStorePath)) {
                persistBackups();
                return;
            }

            Map<String, Map<String, BackupRecord>> loaded = mapper.readValue(
                    Files.readString(backupStorePath),
                    new TypeReference<Map<String, Map<String, BackupRecord>>>() {}
            );

            backupsByUsername.clear();
            for (Map.Entry<String, Map<String, BackupRecord>> entry : loaded.entrySet()) {
                String username = normalizeUsername(entry.getKey());
                backupsByUsername.put(username, new ConcurrentHashMap<>(normalizeBackupStore(entry.getValue())));
            }
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel carregar backups", e);
        }
    }

    private boolean loadAlerts() {
        try {
            Path parent = alertStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            if (!Files.exists(alertStorePath)) {
                return false;
            }

            List<StoredAlertRecord> loaded = mapper.readValue(
                    Files.readString(alertStorePath),
                    new TypeReference<List<StoredAlertRecord>>() {}
            );

            alertsById.clear();
            alertsByChecksum.clear();

            int maxSequence = 10;
            for (StoredAlertRecord stored : loaded) {
                AlertRecord alert = stored.toAlertRecord();
                alertsById.put(alert.id(), alert);
                alertsByChecksum.put(alert.checksum(), alert);
                maxSequence = Math.max(maxSequence, parseAlertSequence(alert.id()));
            }
            alertSequence.set(maxSequence + 1);
            return !loaded.isEmpty();
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel carregar alertas", e);
        }
    }

    private synchronized void persistAlerts() {
        try {
            Path parent = alertStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }

            List<StoredAlertRecord> records = alertsById.values().stream()
                    .map(AlertRecord::toStoredRecord)
                    .toList();
            mapper.writerWithDefaultPrettyPrinter().writeValue(alertStorePath.toFile(), records);
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel salvar alertas", e);
        }
    }

    private synchronized void persistBackups() {
        try {
            Path parent = backupStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }

            Map<String, Map<String, BackupRecord>> snapshot = new LinkedHashMap<>();
            for (Map.Entry<String, Map<String, BackupRecord>> entry : backupsByUsername.entrySet()) {
                snapshot.put(entry.getKey(), new LinkedHashMap<>(entry.getValue()));
            }
            mapper.writerWithDefaultPrettyPrinter().writeValue(backupStorePath.toFile(), snapshot);
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel salvar backups", e);
        }
    }

    private void loadWorkspaceBindings() {
        try {
            Path parent = workspaceBindingStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            if (!Files.exists(workspaceBindingStorePath)) {
                persistWorkspaceBindings();
                return;
            }

            Map<String, String> loaded = mapper.readValue(
                    Files.readString(workspaceBindingStorePath),
                    new TypeReference<Map<String, String>>() {}
            );

            activeWorkspaceByUsername.clear();
            for (Map.Entry<String, String> entry : loaded.entrySet()) {
                String username = normalizeUsername(entry.getKey());
                String workspaceKey = clean(entry.getValue(), "");
                if (!username.isBlank() && !workspaceKey.isBlank()) {
                    activeWorkspaceByUsername.put(username, workspaceKey);
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel carregar vinculos de workspace", e);
        }
    }

    private synchronized void persistWorkspaceBindings() {
        try {
            Path parent = workspaceBindingStorePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            mapper.writerWithDefaultPrettyPrinter().writeValue(workspaceBindingStorePath.toFile(), new LinkedHashMap<>(activeWorkspaceByUsername));
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel salvar vinculos de workspace", e);
        }
    }

    private SessionResponse refreshSession(String refreshToken) {
        SessionRecord current = sessionsByRefresh.get(refreshToken);
        if (current == null || current.expiresAt().isBefore(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Sessao expirada");
        }
        SessionRecord refreshed = current.refreshed(sessionTtlSeconds);
        sessionsByAccess.remove(current.accessToken());
        sessionsByRefresh.remove(current.refreshToken());
        sessionsByAccess.put(refreshed.accessToken(), refreshed);
        sessionsByRefresh.put(refreshed.refreshToken(), refreshed);
        return refreshed.toResponse();
    }

    private SessionRecord issueSession(String subject, String agentId, boolean agentSession) {
        SessionRecord session = new SessionRecord(
                subject,
                agentId,
                agentSession,
                UUID.randomUUID().toString(),
                UUID.randomUUID().toString(),
                Instant.now().plusSeconds(sessionTtlSeconds)
        );
        sessionsByAccess.put(session.accessToken(), session);
        sessionsByRefresh.put(session.refreshToken(), session);
        return session;
    }

    private SessionRecord sessionFromBearer(String bearerToken) {
        String token = cleanBearer(bearerToken);
        SessionRecord session = sessionsByAccess.get(token);
        if (session == null || session.expiresAt().isBefore(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token invalido");
        }
        return session;
    }

    private SessionRecord resolveStreamSession(String bearerOrStreamToken) {
        cleanupExpiredStreamTickets();
        String token = cleanBearer(bearerOrStreamToken);
        if (token.isBlank()) {
            return null;
        }

        SessionRecord bearerSession = sessionsByAccess.get(token);
        if (bearerSession != null && !bearerSession.expiresAt().isBefore(Instant.now())) {
            return bearerSession;
        }

        StreamTicketRecord ticket = streamTicketsByToken.get(token);
        if (ticket == null) {
            return null;
        }
        if (ticket.expiresAt().isBefore(Instant.now())) {
            streamTicketsByToken.remove(token);
            return null;
        }

        SessionRecord session = sessionsByAccess.get(ticket.accessToken());
        if (session == null || session.expiresAt().isBefore(Instant.now())) {
            streamTicketsByToken.remove(token);
            return null;
        }

        return session;
    }

    private void cleanupExpiredStreamTickets() {
        Instant now = Instant.now();
        streamTicketsByToken.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(now));
    }

    private boolean allowAlertRequest(String subject) {
        String key = clean(subject, "unknown");
        long now = System.currentTimeMillis();
        Deque<Long> bucket = alertRateBuckets.computeIfAbsent(key, ignored -> new ConcurrentLinkedDeque<>());
        synchronized (bucket) {
            long cutoff = now - alertRateWindowMs;
            while (!bucket.isEmpty() && bucket.peekFirst() != null && bucket.peekFirst() < cutoff) {
                bucket.pollFirst();
            }
            if (bucket.size() >= alertRateMaxRequests) {
                return false;
            }
            bucket.addLast(now);
            return true;
        }
    }

    private void queueAlertWrite(Runnable task) {
        asyncAlertIoExecutor.submit(task);
    }

    private void recordDetectionLatency(long startedAtNanos) {
        long elapsedMs = Math.max(1, java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAtNanos));
        synchronized (recentDetectionLatenciesMs) {
            recentDetectionLatenciesMs.addLast(elapsedMs);
            while (recentDetectionLatenciesMs.size() > 100) {
                recentDetectionLatenciesMs.pollFirst();
            }
        }
    }

    private int detectionLatencyAverageMs() {
        synchronized (recentDetectionLatenciesMs) {
            if (recentDetectionLatenciesMs.isEmpty()) {
                return 280;
            }
            long total = 0;
            for (Long value : recentDetectionLatenciesMs) {
                total += value;
            }
            return (int) Math.max(1, Math.round((double) total / recentDetectionLatenciesMs.size()));
        }
    }

    private void seedRules() {
        addRule(new RuleRecord("AWS_ACCESS_KEY_001", "AKIA[0-9A-Z]{16}", "CRITICAL", 34, true));
        addRule(new RuleRecord("AWS_SECRET_KEY_002", "aws_secret.*=.*[A-Za-z0-9/+]{40}", "CRITICAL", 8, true));
        addRule(new RuleRecord("GITHUB_TOKEN_003", "gh[ps]_[A-Za-z0-9]{36,255}", "CRITICAL", 21, true));
        addRule(new RuleRecord("GENERIC_API_KEY_004", "api[_-]?key.*=.*[A-Za-z0-9_-]{16,}", "MEDIUM", 10, true));
        addRule(new RuleRecord("PRIVATE_KEY_005", "-----BEGIN (RSA |EC )?PRIVATE KEY-----", "CRITICAL", 14, true));
        addRule(new RuleRecord("PASSWORD_IN_URL_006", "[a-zA-Z]{3,10}://[^/\\s:@]{3,20}:[^/\\s:@]{3,20}@", "CRITICAL", 11, true));
        addRule(new RuleRecord("DOTENV_SECRET_007", "(SECRET|TOKEN|PASSWORD|KEY)\\s*=\\s*.{8,}", "HIGH", 18, true));
        addRule(new RuleRecord("SLACK_TOKEN_008", "xox[baprs]-[0-9A-Za-z-]{10,48}", "CRITICAL", 6, true));
        addRule(new RuleRecord("GENERIC_SECRET_009", "(secret|password)\\s*[=:]\\s*['\"][^'\"]{8,}", "LOW", 3, true));
    }

    private void addRule(RuleRecord rule) {
        rulesById.put(rule.id(), rule);
    }

    private void seedAgents() {
        registerSeedAgent("agent-prod-backend-a3f9", "PRODUCTION", "prod-server-01", 2.3, 34, "2026-04-07T09:14:01-03:00");
        registerSeedAgent("agent-prod-api-x9z2", "PRODUCTION", "prod-server-02", 1.8, 21, "2026-04-07T09:10:12-03:00");
        registerSeedAgent("agent-stg-01-b2c1", "STAGING", "stg-server-01", 3.1, 42, "2026-04-07T09:13:03-03:00");
        registerSeedAgent("agent-stg-02-g7h8", "STAGING", "stg-server-02", 0.9, 11, "2026-04-07T09:09:00-03:00");
        registerSeedAgent("agent-dev-01-c3d4", "DEVELOPMENT", "dev-laptop-01", 4.2, 28, "2026-04-07T09:14:11-03:00");
        registerSeedAgent("agent-dev-02-e5f6", "DEVELOPMENT", "dev-laptop-02", 0.0, 7, "2026-04-07T06:00:00-03:00");
        registerSeedAgent("agent-dev-03-i9j0", "DEVELOPMENT", "dev-laptop-03", 1.4, 0, "2026-04-07T09:06:00-03:00");
        registerSeedAgent("agent-ci-k1l2", "STAGING", "ci-runner-01", 2.7, 0, "2026-04-07T09:12:30-03:00");
    }

    private void registerSeedAgent(String id, String environment, String name, double cpu, int pending, String lastSeen) {
        String token = "seed-" + id;
        AgentRecord agent = new AgentRecord(id, environment, name, true, cpu, pending, lastSeen, token, null, null);
        agentsById.put(agent.agentId(), agent);
        agentsByToken.put(agent.agentToken(), agent);
    }

    private void seedAlerts() {
        seedAlert("alrt_001", "CRITICAL", "AWS_ACCESS_KEY_001", "AKIA*****EXAMPLE", "/app/config/.env", "agent-prod-backend-a3f9", "2026-04-07T09:12:03-03:00", "OPEN", 42, "seed-001");
        seedAlert("alrt_002", "CRITICAL", "GITHUB_TOKEN_003", "ghp_aBc****Z123", "/app/src/utils/api.js", "agent-prod-backend-a3f9", "2026-04-07T08:55:17-03:00", "OPEN", 7, "seed-002");
        seedAlert("alrt_003", "HIGH", "DOTENV_SECRET_007", "SECRET=[REDACTED]", "/srv/.env.production", "agent-stg-01-b2c1", "2026-04-07T08:30:44-03:00", "OPEN", 15, "seed-003");
        seedAlert("alrt_004", "HIGH", "PRIVATE_KEY_005", "[PRIVATE KEY REDACTED]", "/etc/ssl/private.pem", "agent-prod-api-x9z2", "2026-04-07T07:48:22-03:00", "RESOLVED", 1, "seed-004");
        seedAlert("alrt_005", "MEDIUM", "PASSWORD_IN_URL_006", "jdbc:mysql://user:****@host/db", "/app/application.properties", "agent-stg-01-b2c1", "2026-04-07T07:20:11-03:00", "OPEN", 23, "seed-005");
        seedAlert("alrt_006", "MEDIUM", "SLACK_TOKEN_008", "xox*****redacted", "/app/integrations/slack.js", "agent-dev-01-c3d4", "2026-04-07T06:55:08-03:00", "IGNORED", 11, "seed-006");
        seedAlert("alrt_007", "CRITICAL", "AWS_ACCESS_KEY_001", "AKIA*****TESTKEY", "/scripts/deploy.sh", "agent-prod-backend-a3f9", "2026-04-07T06:12:59-03:00", "OPEN", 88, "seed-007");
        seedAlert("alrt_008", "LOW", "GENERIC_SECRET_009", "SECRET=[REDACTED]", "/config/dev.yaml", "agent-dev-02-e5f6", "2026-04-07T05:40:33-03:00", "RESOLVED", 3, "seed-008");
        seedAlert("alrt_009", "HIGH", "GITHUB_TOKEN_003", "ghs_****redacted", "/ci/pipeline.yml", "agent-stg-02-g7h8", "2026-04-07T05:10:44-03:00", "OPEN", 56, "seed-009");
        seedAlert("alrt_010", "MEDIUM", "GENERIC_API_KEY_004", "apikey_****redact", "/src/services/payment.ts", "agent-prod-api-x9z2", "2026-04-07T04:22:17-03:00", "OPEN", 19, "seed-010");
    }

    private void seedAlert(String id, String severity, String ruleId, String secretPreview, String filePath, String agentId, String eventTime, String status, int line, String checksum) {
        AlertRecord alert = new AlertRecord(id, severity, ruleId, secretPreview, filePath, agentId, parseInstant(eventTime), status, line, checksum, "{}", "SCANNED", "none", false, "", "", null, null);
        alertsById.put(id, alert);
        alertsByChecksum.put(checksum, alert);
    }

    private void seedAudit() {
        auditLogs.add(new AuditRecord("2026-04-07T09:14:01-03:00", "ALERT_CREATED", "alrt_001", "agent-prod-backend-a3f9", "172.20.0.5"));
        auditLogs.add(new AuditRecord("2026-04-07T09:12:03-03:00", "ALERT_CREATED", "alrt_002", "agent-prod-backend-a3f9", "172.20.0.5"));
        auditLogs.add(new AuditRecord("2026-04-07T08:50:22-03:00", "ALERT_RESOLVED", "alrt_004", "joao.paulo", "192.168.1.10"));
        auditLogs.add(new AuditRecord("2026-04-07T08:30:11-03:00", "USER_LOGIN", "session", "joao.paulo", "192.168.1.10"));
        auditLogs.add(new AuditRecord("2026-04-07T07:55:44-03:00", "AGENT_REGISTERED", "agent-ci-k1l2", "isadora.rodrigues", "192.168.1.22"));
        auditLogs.add(new AuditRecord("2026-04-07T07:20:11-03:00", "ALERT_CREATED", "alrt_005", "agent-stg-01-b2c1", "172.20.0.6"));
        auditLogs.add(new AuditRecord("2026-04-07T06:55:08-03:00", "ALERT_IGNORED", "alrt_006", "joao.paulo", "192.168.1.10"));
        auditLogs.add(new AuditRecord("2026-04-07T06:00:00-03:00", "USER_LOGIN", "session", "isadora.rodrigues", "192.168.1.22"));
    }

    private void audit(String action, String resource, String actor, String ip) {
        auditLogs.add(0, new AuditRecord(nowIso(), action, resource, actor, ip));
    }

    private SessionRecord safeSessionFromBearer(String bearerToken) {
        try {
            return sessionFromBearer(bearerToken);
        } catch (ResponseStatusException ex) {
            return null;
        }
    }

    private String resolveHumanUsername(String bearerToken) {
        SessionRecord session = safeSessionFromBearer(bearerToken);
        if (session == null || session.agentSession()) {
            return null;
        }
        return session.subject();
    }

    private String resolveAlertOwner(AlertRecord alert) {
        String directOwner = clean(alert.ownerUsername(), "");
        if (!directOwner.isBlank()) {
            return directOwner;
        }

        AgentRecord agent = agentsById.get(alert.agentId());
        if (agent != null) {
            String agentOwner = clean(agent.ownerUsername(), "");
            if (!agentOwner.isBlank()) {
                return agentOwner;
            }
        }

        return "";
    }

    private List<AlertRecord> scopeAlerts(SessionRecord session) {
        List<AlertRecord> all = new ArrayList<>(alertsById.values());
        if (session == null) {
            return all;
        }

        String workspaceKey = sessionWorkspaceKey(session);
        if (workspaceKey.isBlank()) {
            return List.of();
        }

        List<AlertRecord> scoped = all.stream()
                .filter(alert -> {
                    String alertWorkspace = clean(resolveAlertWorkspace(alert), "");
                    return workspaceKey.equalsIgnoreCase(alertWorkspace);
                })
                .toList();
        return new ArrayList<>(scoped);
    }

    private List<AgentRecord> scopeAgents(SessionRecord session) {
        List<AgentRecord> all = new ArrayList<>(agentsById.values());
        if (session == null) {
            return all;
        }

        String workspaceKey = sessionWorkspaceKey(session);
        if (workspaceKey.isBlank()) {
            return List.of();
        }

        List<AgentRecord> scoped = all.stream()
                .filter(agent -> {
                    String agentWorkspace = clean(agent.workspaceKey(), "");
                    return workspaceKey.equalsIgnoreCase(agentWorkspace);
                })
                .toList();
        return new ArrayList<>(scoped);
    }

    private String sessionWorkspaceKey(SessionRecord session) {
        if (session == null) {
            return "";
        }

        if (session.agentSession()) {
            AgentRecord agent = agentsById.get(clean(session.subject(), ""));
            if (agent != null) {
                return clean(agent.workspaceKey(), "");
            }
            return "";
        }

        String owner = clean(session.subject(), "");
        return clean(activeWorkspaceByUsername.getOrDefault(owner, ""), "");
    }

    private void rebindWorkspaceOwnership(String ownerUsername, String workspaceKey, String workspaceRoot) {
        if (ownerUsername == null || ownerUsername.isBlank() || workspaceKey == null || workspaceKey.isBlank()) {
            return;
        }

        String normalizedWorkspaceRoot = normalizePath(workspaceRoot);
        if (normalizedWorkspaceRoot.isBlank()) {
            return;
        }

        boolean alertsChanged = false;
        for (AlertRecord alert : new ArrayList<>(alertsById.values())) {
            if (!isPathWithinWorkspace(alert.filePath(), normalizedWorkspaceRoot)) {
                continue;
            }

            AlertRecord updated = alert.withOwnership(ownerUsername, workspaceKey);
            alertsById.put(updated.id(), updated);
            alertsByChecksum.put(updated.checksum(), updated);
            alertsChanged = true;
        }

        boolean backupsChanged = false;
        Map<String, BackupRecord> currentUserBackups = backupsByUsername.computeIfAbsent(ownerUsername, key -> new ConcurrentHashMap<>());
        for (Map.Entry<String, Map<String, BackupRecord>> entry : new ArrayList<>(backupsByUsername.entrySet())) {
            if (ownerUsername.equalsIgnoreCase(entry.getKey())) {
                continue;
            }

            Map<String, BackupRecord> ownerBackups = entry.getValue();
            if (ownerBackups == null || ownerBackups.isEmpty()) {
                continue;
            }

            for (Map.Entry<String, BackupRecord> backupEntry : new ArrayList<>(ownerBackups.entrySet())) {
                AlertRecord alert = alertsById.get(backupEntry.getKey());
                if (alert == null || !isPathWithinWorkspace(alert.filePath(), normalizedWorkspaceRoot)) {
                    continue;
                }

                currentUserBackups.put(backupEntry.getKey(), backupEntry.getValue());
                ownerBackups.remove(backupEntry.getKey());
                backupsChanged = true;
            }
        }

        if (alertsChanged) {
            persistAlerts();
        }
        if (backupsChanged) {
            persistBackups();
        }
    }

    private String normalizePath(String value) {
        return clean(value, "")
                .replace('\\', '/')
                .replaceAll("/+", "/")
                .toLowerCase(Locale.ROOT)
                .replaceAll("/$", "");
    }

    private boolean isPathWithinWorkspace(String filePath, String workspaceRoot) {
        String normalizedFilePath = normalizePath(filePath);
        if (normalizedFilePath.isBlank() || workspaceRoot == null || workspaceRoot.isBlank()) {
            return false;
        }

        return normalizedFilePath.equals(workspaceRoot) || normalizedFilePath.startsWith(workspaceRoot + "/");
    }

    private String resolveAlertWorkspace(AlertRecord alert) {
        String directWorkspace = clean(alert.workspaceKey(), "");
        if (!directWorkspace.isBlank()) {
            return directWorkspace;
        }

        AgentRecord agent = agentsById.get(alert.agentId());
        if (agent != null) {
            String agentWorkspace = clean(agent.workspaceKey(), "");
            if (!agentWorkspace.isBlank()) {
                return agentWorkspace;
            }
        }

        return "";
    }

    private String workspaceKey(String watchPaths) {
        String normalized = clean(watchPaths, "")
                .replace('\\', '/')
                .replaceAll("/+", "/")
                .toLowerCase(Locale.ROOT);
        if (normalized.isBlank()) {
            return "";
        }

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(normalized.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 12 && i < hash.length; i++) {
                sb.append(String.format("%02x", hash[i]));
            }
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(normalized.hashCode());
        }
    }

    private String decryptPayload(String dataBase64) {
        try {
            if (dataBase64 != null && dataBase64.startsWith("HYBRID:")) {
                String encoded = dataBase64.substring("HYBRID:".length());
                Map<String, Object> envelope = mapper.readValue(
                        new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8),
                        new TypeReference<Map<String, Object>>() {}
                );

                byte[] encryptedKey = Base64.getDecoder().decode(String.valueOf(envelope.getOrDefault("ek", "")));
                byte[] iv = Base64.getDecoder().decode(String.valueOf(envelope.getOrDefault("iv", "")));
                byte[] ciphertext = Base64.getDecoder().decode(String.valueOf(envelope.getOrDefault("ct", "")));
                byte[] tag = Base64.getDecoder().decode(String.valueOf(envelope.getOrDefault("tag", "")));

                Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                AlgorithmParameterSpec oaepParams = new OAEPParameterSpec(
                        "SHA-256",
                        "MGF1",
                        MGF1ParameterSpec.SHA256,
                        PSource.PSpecified.DEFAULT
                );
                rsaCipher.init(Cipher.DECRYPT_MODE, rsaKeyPair.getPrivate(), oaepParams);
                byte[] aesKeyBytes = rsaCipher.doFinal(encryptedKey);

                Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
                aesCipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKeyBytes, "AES"), new GCMParameterSpec(128, iv));
                byte[] combined = new byte[ciphertext.length + tag.length];
                System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
                System.arraycopy(tag, 0, combined, ciphertext.length, tag.length);
                return new String(aesCipher.doFinal(combined), StandardCharsets.UTF_8);
            }

            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            AlgorithmParameterSpec oaepParams = new OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    MGF1ParameterSpec.SHA256,
                    PSource.PSpecified.DEFAULT
            );
            cipher.init(Cipher.DECRYPT_MODE, rsaKeyPair.getPrivate(), oaepParams);
            byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(dataBase64));
            return new String(decrypted, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Payload RSA invalido");
        }
    }

    private void verifyHmac(String rawPayload, String expected) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String actual = bytesToHex(mac.doFinal(rawPayload.getBytes(StandardCharsets.UTF_8)));
            if (!actual.equalsIgnoreCase(expected)) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Assinatura HMAC invalida");
            }
        } catch (ResponseStatusException ex) {
            throw ex;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Falha na validacao HMAC");
        }
    }

    private void verifyChecksum(String rawPayload, String expected) {
        String actual = sha256Hex(rawPayload);
        if (!actual.equalsIgnoreCase(expected)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Checksum invalido");
        }
    }

    private Map<String, Object> parseJsonMap(String raw) {
        try {
            return mapper.readValue(raw, new TypeReference<Map<String, Object>>() {});
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "JSON do payload invalido");
        }
    }

    private String normalizeAlertStatus(String status) {
        String value = clean(status, "OPEN").toUpperCase(Locale.ROOT);
        if (!List.of("OPEN", "RESOLVED", "IGNORED").contains(value)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Status invalido");
        }
        return value;
    }

    private String nextAlertId() {
        return String.format("alrt_%03d", alertSequence.getAndIncrement());
    }

    private static int parseAlertSequence(String alertId) {
        try {
            if (alertId == null) return 0;
            String normalized = alertId.trim().toLowerCase(Locale.ROOT);
            if (!normalized.startsWith("alrt_")) return 0;
            return Integer.parseInt(normalized.substring(5));
        } catch (Exception ignored) {
            return 0;
        }
    }

    private String normalizeEnvironment(String environment) {
        String value = clean(environment, "DEVELOPMENT").toUpperCase(Locale.ROOT);
        return List.of("PRODUCTION", "STAGING", "DEVELOPMENT").contains(value) ? value : "DEVELOPMENT";
    }

    private static String clean(String value, String fallback) {
        return value == null ? fallback : value.trim();
    }

    private static String normalizeUsername(String username) {
        return clean(username, "").trim().toLowerCase(Locale.ROOT);
    }

    private static Map<String, BackupRecord> normalizeBackupStore(Map<String, BackupRecord> backups) {
        if (backups == null || backups.isEmpty()) {
            return Map.of();
        }

        Map<String, BackupRecord> normalized = new LinkedHashMap<>();
        for (Map.Entry<String, BackupRecord> entry : backups.entrySet()) {
            String alertId = clean(entry.getKey(), "");
            BackupRecord record = normalizeBackupRecord(entry.getValue());
            if (!alertId.isBlank() && record != null) {
                normalized.put(alertId, record);
            }
        }
        return normalized;
    }

    private static Map<String, BackupRecord> copyBackupStore(Map<String, BackupRecord> backups) {
        Map<String, BackupRecord> copy = new LinkedHashMap<>();
        for (Map.Entry<String, BackupRecord> entry : backups.entrySet()) {
            copy.put(entry.getKey(), entry.getValue());
        }
        return copy;
    }

    private static BackupRecord normalizeBackupRecord(BackupRecord record) {
        if (record == null) {
            return null;
        }

        boolean backupCreated = record.backupCreated();
        String backupPath = clean(record.backupPath(), "");
        String backupContent = record.backupContent() == null ? "" : record.backupContent();
        String savedAt = clean(record.savedAt(), "");
        if (savedAt.isBlank()) {
            savedAt = nowIso();
        }

        if (!backupCreated && backupPath.isBlank() && backupContent.isBlank()) {
            return null;
        }

        return new BackupRecord(backupCreated, backupPath, backupContent, savedAt);
    }

    private static String cleanBearer(String bearerToken) {
        if (bearerToken == null) return "";
        String token = bearerToken.trim();
        return token.toLowerCase(Locale.ROOT).startsWith("bearer ") ? token.substring(7).trim() : token;
    }

    private static String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static int safeInt(Object value) {
        try {
            return Integer.parseInt(String.valueOf(value));
        } catch (Exception ignored) {
            return 0;
        }
    }

    private static Instant parseInstant(Object value) {
        try {
            return OffsetDateTime.parse(String.valueOf(value)).toInstant();
        } catch (Exception ignored) {
            return Instant.now();
        }
    }

    private static double round1(double value) {
        return Math.round(value * 10.0) / 10.0;
    }

    private static String nowIso() {
        return OffsetDateTime.now(ZoneOffset.UTC).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
    }

    private static String shortId() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    }

    private static String sha256Hex(String raw) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return bytesToHex(digest.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String randomSecretHex(int bytes) {
        byte[] buffer = new byte[bytes];
        new SecureRandom().nextBytes(buffer);
        return bytesToHex(buffer);
    }

    private static String hashPassword(String password, String salt) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(salt.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) ':');
            digest.update(password.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(digest.digest());
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel gerar hash da senha", e);
        }
    }

    private static KeyPair createKeyPair() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(4096);
            return gen.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Nao foi possivel gerar chave RSA", e);
        }
    }

    private static String toPem(PublicKey key) {
        return toPem("PUBLIC KEY", key.getEncoded());
    }

    private static String toPem(String type, byte[] encoded) {
        String base64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(encoded);
        return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----";
    }

    private AgentRecord agentFromToken(String token) {
        AgentRecord agent = agentsByToken.get(token);
        if (agent == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agente invalido");
        }
        return agent;
    }

    public AgentRecord agentByIdOrThrow(String agentId) {
        AgentRecord agent = agentsById.get(agentId);
        if (agent == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Agente nao encontrado");
        }
        return agent;
    }

    public AlertResponse alertById(String id) {
        AlertRecord record = alertsById.get(id);
        if (record == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Alerta nao encontrado");
        }
        return record.toResponse();
    }
}

record LoginRequest(String username, String password) {}
record RegisterRequest(String username, String password) {}
record RefreshRequest(@JsonProperty("refresh_token") String refreshToken) {}
record AgentAuthRequest(@JsonProperty("agent_id") String agentId, @JsonProperty("agent_token") String agentToken, String timestamp) {}
record AgentRegistrationRequest(
        String name,
        String environment,
        @JsonProperty("watch_paths") String watchPaths,
        @JsonProperty("owner_username") String ownerUsername,
        @JsonProperty("owner_access_token") String ownerAccessToken
) {}
record AlertEnvelopeRequest(String data, String signature, String checksum, @JsonProperty("agent_id") String agentId, String severity, @JsonProperty("event_time") String eventTime, @JsonProperty("rule_id") String ruleId, @JsonProperty("file_path") String filePath) {}
record AlertUpdateRequest(String status, String resolutionNote) {}
record SessionResponse(String username, String accessToken, String refreshToken, String expiresAt, boolean loggedIn) {}
record AgentAuthResponse(@JsonProperty("access_token") String accessToken, @JsonProperty("refresh_token") String refreshToken, @JsonProperty("expires_in") int expiresIn, @JsonProperty("agent_id") String agentId) {}
record AgentRegistrationResponse(@JsonProperty("agentId") String agentId, @JsonProperty("agent_token") String agentToken, @JsonProperty("publicKey") String publicKey, @JsonProperty("hmacSecret") String hmacSecret, @JsonProperty("ownerUsername") String ownerUsername, @JsonProperty("workspaceKey") String workspaceKey, int rateLimit, String createdAt) {}
record BackupRecord(@JsonProperty("backupCreated") boolean backupCreated, @JsonProperty("backupPath") String backupPath, @JsonProperty("backupContent") String backupContent, @JsonProperty("savedAt") String savedAt) {}
record BackupAttachmentRequest(@JsonProperty("backupCreated") boolean backupCreated, @JsonProperty("backupPath") String backupPath, @JsonProperty("backupContent") String backupContent, @JsonProperty("savedAt") String savedAt) {}
record DashboardSummary(@JsonProperty("alertsTotal") int alertsTotal, @JsonProperty("agentsOnline") int agentsOnline, @JsonProperty("agentsTotal") int agentsTotal, @JsonProperty("openAlerts") int openAlerts, @JsonProperty("resolvedAlerts") int resolvedAlerts, @JsonProperty("ignoredAlerts") int ignoredAlerts, @JsonProperty("avgDetectionMs") int avgDetectionMs, @JsonProperty("falsePositivePct") double falsePositivePct, @JsonProperty("avgCpuUsagePct") double avgCpuUsagePct, @JsonProperty("bySeverity") Map<String, Integer> bySeverity) {}
record AuditRecord(String ts, String action, String resource, String actor, String ip) {}
record RuleRecord(String id, String pattern, String sev, int count, boolean active) {}
record StoredUserRecord(String username, String passwordSalt, String passwordHash, String createdAt) {
    StoredUserRecord withUsername(String normalizedUsername) {
        return new StoredUserRecord(normalizedUsername, passwordSalt, passwordHash, createdAt);
    }
}

final class AgentRecord {
    private final String agentId;
    private final String environment;
    private final String name;
    private final boolean active;
    private final double cpuUsagePct;
    private final int bufferPending;
    private final String lastSeen;
    private final String agentToken;
    private final String ownerUsername;
    private final String workspaceKey;

    AgentRecord(String agentId, String environment, String name, boolean active, double cpuUsagePct, int bufferPending, String lastSeen, String agentToken, String ownerUsername, String workspaceKey) {
        this.agentId = agentId;
        this.environment = environment;
        this.name = name;
        this.active = active;
        this.cpuUsagePct = cpuUsagePct;
        this.bufferPending = bufferPending;
        this.lastSeen = lastSeen;
        this.agentToken = agentToken;
        this.ownerUsername = ownerUsername;
        this.workspaceKey = workspaceKey;
    }

    String agentId() { return agentId; }
    String environment() { return environment; }
    String name() { return name; }
    boolean active() { return active; }
    double cpuUsagePct() { return cpuUsagePct; }
    int bufferPending() { return bufferPending; }
    String lastSeen() { return lastSeen; }
    String agentToken() { return agentToken; }
    String ownerUsername() { return ownerUsername; }
    String workspaceKey() { return workspaceKey; }

    AgentRecord withLastSeen(String lastSeen) {
        return new AgentRecord(agentId, environment, name, active, cpuUsagePct, bufferPending, lastSeen, agentToken, ownerUsername, workspaceKey);
    }

    AgentResponse toResponse() {
        return new AgentResponse(agentId, environment, name, active, cpuUsagePct, bufferPending, lastSeen, ownerUsername);
    }
}

record AgentResponse(@JsonProperty("agentId") String agentId, String environment, String name, boolean active, @JsonProperty("cpuUsagePct") double cpuUsagePct, @JsonProperty("bufferPending") int bufferPending, @JsonProperty("lastSeen") String lastSeen, @JsonProperty("ownerUsername") String ownerUsername) {}

final class AlertRecord {
    private final String id;
    private final String severity;
    private final String ruleId;
    private final String secretPreview;
    private final String filePath;
    private final String agentId;
    private final Instant eventTime;
    private final String status;
    private final int lineNumber;
    private final String checksum;
    private final String rawPayload;
    private final String remediation;
    private final String remediationActor;
    private final boolean backupCreated;
    private final String backupPath;
    private final String backupContent;
    private final String ownerUsername;
    private final String workspaceKey;

    AlertRecord(String id, String severity, String ruleId, String secretPreview, String filePath, String agentId, Instant eventTime, String status, int lineNumber, String checksum, String rawPayload, String remediation, String remediationActor, boolean backupCreated, String backupPath, String backupContent, String ownerUsername, String workspaceKey) {
        this.id = id;
        this.severity = severity;
        this.ruleId = ruleId;
        this.secretPreview = secretPreview;
        this.filePath = filePath;
        this.agentId = agentId;
        this.eventTime = eventTime;
        this.status = status;
        this.lineNumber = lineNumber;
        this.checksum = checksum;
        this.rawPayload = rawPayload;
        this.remediation = remediation;
        this.remediationActor = remediationActor;
        this.backupCreated = backupCreated;
        this.backupPath = backupPath;
        this.backupContent = backupContent;
        this.ownerUsername = ownerUsername;
        this.workspaceKey = workspaceKey;
    }

    String id() { return id; }
    String severity() { return severity; }
    String ruleId() { return ruleId; }
    String secretPreview() { return secretPreview; }
    String filePath() { return filePath; }
    String agentId() { return agentId; }
    Instant eventTime() { return eventTime; }
    String status() { return status; }
    int lineNumber() { return lineNumber; }
    String checksum() { return checksum; }
    String rawPayload() { return rawPayload; }
    String remediation() { return remediation; }
    String remediationActor() { return remediationActor; }
    boolean backupCreated() { return backupCreated; }
    String backupPath() { return backupPath; }
    String backupContent() { return backupContent; }
    String ownerUsername() { return ownerUsername; }
    String workspaceKey() { return workspaceKey; }

    AlertRecord withStatus(String status, String note) {
        return new AlertRecord(id, severity, ruleId, secretPreview, filePath, agentId, eventTime, status, lineNumber, checksum, rawPayload, remediation, remediationActor, backupCreated, backupPath, backupContent, ownerUsername, workspaceKey);
    }

    AlertRecord withRemediation(String remediation, String remediationActor, boolean backupCreated, String backupPath) {
        return new AlertRecord(id, severity, ruleId, secretPreview, filePath, agentId, eventTime, status, lineNumber, checksum, rawPayload, remediation, remediationActor, backupCreated, backupPath, backupContent, ownerUsername, workspaceKey);
    }

    AlertRecord withBackupDetails(boolean backupCreated, String backupPath, String backupContent) {
        return new AlertRecord(id, severity, ruleId, secretPreview, filePath, agentId, eventTime, status, lineNumber, checksum, rawPayload, remediation, remediationActor, backupCreated, backupPath, backupContent, ownerUsername, workspaceKey);
    }

    AlertRecord withOwnership(String ownerUsername, String workspaceKey) {
        return new AlertRecord(id, severity, ruleId, secretPreview, filePath, agentId, eventTime, status, lineNumber, checksum, rawPayload, remediation, remediationActor, backupCreated, backupPath, backupContent, ownerUsername, workspaceKey);
    }

    AlertResponse toResponse() {
        return new AlertResponse(id, severity, ruleId, secretPreview, filePath, agentId, eventTime.toString(), status, lineNumber, remediation, remediationActor, backupCreated, backupPath, backupContent, ownerUsername);
    }

    StoredAlertRecord toStoredRecord() {
        return new StoredAlertRecord(id, severity, ruleId, secretPreview, filePath, agentId, eventTime.toString(), status, lineNumber, checksum, rawPayload, remediation, remediationActor, backupCreated, backupPath, backupContent, ownerUsername, workspaceKey);
    }
}

record AlertResponse(String id, String severity, @JsonProperty("ruleId") String ruleId, @JsonProperty("secretPreview") String secretPreview, @JsonProperty("filePath") String filePath, @JsonProperty("agentId") String agentId, @JsonProperty("eventTime") String eventTime, String status, @JsonProperty("lineNumber") int lineNumber, @JsonProperty("remediation") String remediation, @JsonProperty("remediationActor") String remediationActor, @JsonProperty("backupCreated") boolean backupCreated, @JsonProperty("backupPath") String backupPath, @JsonProperty("backupContent") String backupContent, @JsonProperty("ownerUsername") String ownerUsername) {}
record StoredAlertRecord(String id, String severity, @JsonProperty("ruleId") String ruleId, @JsonProperty("secretPreview") String secretPreview, @JsonProperty("filePath") String filePath, @JsonProperty("agentId") String agentId, @JsonProperty("eventTime") String eventTime, String status, @JsonProperty("lineNumber") int lineNumber, String checksum, @JsonProperty("rawPayload") String rawPayload, @JsonProperty("remediation") String remediation, @JsonProperty("remediationActor") String remediationActor, @JsonProperty("backupCreated") boolean backupCreated, @JsonProperty("backupPath") String backupPath, @JsonProperty("backupContent") String backupContent, @JsonProperty("ownerUsername") String ownerUsername, @JsonProperty("workspaceKey") String workspaceKey) {
    AlertRecord toAlertRecord() {
        Instant parsedEventTime;
        try {
            parsedEventTime = OffsetDateTime.parse(eventTime).toInstant();
        } catch (Exception ignored) {
            parsedEventTime = Instant.now();
        }
        return new AlertRecord(id, severity, ruleId, secretPreview, filePath, agentId, parsedEventTime, status, lineNumber, checksum, rawPayload, remediation, remediationActor, backupCreated, backupPath, backupContent, ownerUsername, workspaceKey);
    }
}

record SessionRecord(String subject, String agentId, boolean agentSession, String accessToken, String refreshToken, Instant expiresAt) {
    SessionRecord refreshed(long ttlSeconds) {
        return new SessionRecord(subject, agentId, agentSession, UUID.randomUUID().toString(), UUID.randomUUID().toString(), Instant.now().plusSeconds(ttlSeconds));
    }

    SessionResponse toResponse() {
        return new SessionResponse(subject, accessToken, refreshToken, expiresAt.toString(), true);
    }
}
record StreamTicketRecord(String accessToken, boolean agentSession, Instant expiresAt) {}
