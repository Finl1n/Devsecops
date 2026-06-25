import os from 'os'
import logger from '../config/logger.js'
import { sendAlert } from '../transport/index.js'

function toMb(bytes) {
  return Math.round((bytes / 1024 / 1024) * 10) / 10
}

function parseNumber(value, fallback) {
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : fallback
}

function parseBool(value, fallback = true) {
  if (value == null || value === '') return fallback
  return String(value).toLowerCase() !== 'false'
}

function classifySeverity(systemUsedPercent, processRssMb, config) {
  if (systemUsedPercent >= config.criticalSystemPercent || processRssMb >= config.criticalProcessRssMb) return 'CRITICAL'
  if (systemUsedPercent >= config.highSystemPercent || processRssMb >= config.highProcessRssMb) return 'HIGH'
  if (systemUsedPercent >= config.warnSystemPercent || processRssMb >= config.warnProcessRssMb) return 'MEDIUM'
  return null
}

function buildSnapshot(config) {
  const mem = process.memoryUsage()
  const totalMb = toMb(os.totalmem())
  const freeMb = toMb(os.freemem())
  const usedMb = Math.max(totalMb - freeMb, 0)
  const usedPercent = totalMb > 0 ? Math.round((usedMb / totalMb) * 1000) / 10 : 0
  const processRssMb = toMb(mem.rss)
  const heapUsedMb = toMb(mem.heapUsed)
  const heapTotalMb = toMb(mem.heapTotal)
  const externalMb = toMb(mem.external)
  const arrayBuffersMb = toMb(mem.arrayBuffers ?? 0)
  const severity = classifySeverity(usedPercent, processRssMb, config)

  return {
    severity,
    raw: {
      type: 'MEMORY_WATCHDOG',
      severity: severity ?? 'LOW',
      agent_id: config.agentId,
      event_time: new Date().toISOString(),
      rule_id: 'RAM_WATCHDOG_001',
      file_path: 'system://memory',
      secret_preview: `RAM atual ${usedMb.toFixed(1)}MB de ${totalMb.toFixed(1)}MB (${usedPercent.toFixed(1)}%)`,
      memory_scope: 'system',
      process_rss_mb: processRssMb,
      process_heap_used_mb: heapUsedMb,
      process_heap_total_mb: heapTotalMb,
      process_external_mb: externalMb,
      process_array_buffers_mb: arrayBuffersMb,
      system_total_mb: totalMb,
      system_free_mb: freeMb,
      system_used_mb: usedMb,
      system_used_percent: usedPercent,
      threshold_warn_system_percent: config.warnSystemPercent,
      threshold_high_system_percent: config.highSystemPercent,
      threshold_critical_system_percent: config.criticalSystemPercent,
      threshold_warn_process_rss_mb: config.warnProcessRssMb,
      threshold_high_process_rss_mb: config.highProcessRssMb,
      threshold_critical_process_rss_mb: config.criticalProcessRssMb,
      hostname: os.hostname(),
    },
  }
}

async function emitSnapshot(config, state) {
  const snapshot = buildSnapshot(config)
  const now = Date.now()
  const fingerprint = `${snapshot.raw.rule_id}:${snapshot.raw.severity}:${Math.round(snapshot.raw.system_used_percent)}:${Math.round(snapshot.raw.process_rss_mb)}`
  const lastSentAt = state.lastByFingerprint.get(fingerprint) ?? 0
  const shouldSend = snapshot.severity && (now - lastSentAt >= config.cooldownMs)

  logger.info(
    `[Watchdog] RAM ${snapshot.raw.system_used_percent.toFixed(1)}% | process=${snapshot.raw.process_rss_mb.toFixed(1)}MB | system=${snapshot.raw.system_used_mb.toFixed(1)}MB/${snapshot.raw.system_total_mb.toFixed(1)}MB | severity=${snapshot.severity ?? 'OK'}`
  )

  if (!shouldSend) return

  state.lastByFingerprint.set(fingerprint, now)
  try {
    await sendAlert(snapshot.raw)
    logger.warn(
      `[Watchdog] Alerta de memoria enviado | severity=${snapshot.raw.severity} | system=${snapshot.raw.system_used_percent.toFixed(1)}%`
    )
  } catch (err) {
    logger.error(`[Watchdog] Falha ao enviar alerta de memoria: ${err.message}`)
  }
}

export function startMemoryWatchdog(overrides = {}) {
  if (!parseBool(process.env.WATCHDOG_ENABLED ?? 'true')) {
    logger.info('[Watchdog] Desabilitado por configuracao')
    return { stop: async () => {} }
  }

  const config = {
    agentId: overrides.agentId ?? process.env.AGENT_ID ?? 'unknown-agent',
    intervalMs: parseNumber(overrides.intervalMs ?? process.env.WATCHDOG_INTERVAL_MS, 30_000),
    cooldownMs: parseNumber(overrides.cooldownMs ?? process.env.WATCHDOG_COOLDOWN_MS, 5 * 60_000),
    warnSystemPercent: parseNumber(overrides.warnSystemPercent ?? process.env.WATCHDOG_SYSTEM_WARN_PERCENT, 70),
    highSystemPercent: parseNumber(overrides.highSystemPercent ?? process.env.WATCHDOG_SYSTEM_HIGH_PERCENT, 80),
    criticalSystemPercent: parseNumber(overrides.criticalSystemPercent ?? process.env.WATCHDOG_SYSTEM_CRITICAL_PERCENT, 90),
    warnProcessRssMb: parseNumber(overrides.warnProcessRssMb ?? process.env.WATCHDOG_PROCESS_WARN_MB, 250),
    highProcessRssMb: parseNumber(overrides.highProcessRssMb ?? process.env.WATCHDOG_PROCESS_HIGH_MB, 400),
    criticalProcessRssMb: parseNumber(overrides.criticalProcessRssMb ?? process.env.WATCHDOG_PROCESS_CRITICAL_MB, 600),
  }

  const state = {
    timer: null,
    stopped: false,
    lastByFingerprint: new Map(),
  }

  logger.info(
    `[Watchdog] Ativo | intervalo=${config.intervalMs}ms | warn=${config.warnSystemPercent}% | high=${config.highSystemPercent}% | critical=${config.criticalSystemPercent}%`
  )

  const tick = async () => {
    if (state.stopped) return
    await emitSnapshot(config, state)
  }

  tick()
  state.timer = setInterval(tick, config.intervalMs)
  state.timer.unref?.()

  return {
    stop: async () => {
      state.stopped = true
      if (state.timer) clearInterval(state.timer)
    },
  }
}
