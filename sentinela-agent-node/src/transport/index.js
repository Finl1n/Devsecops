import axios from 'axios'
import fs from 'fs/promises'
import os from 'os'
import path from 'path'
import { fileURLToPath } from 'url'
import { buildEncryptedEnvelope } from '../crypto/index.js'
import { alertBuffer } from '../buffer/index.js'
import logger from '../config/logger.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const STATE_FILE = path.resolve(
  process.cwd(),
  '.sentinela-agent.state.json'
)

const DEFAULT_API_BASE = 'http://localhost:8080/api/v1'
const SESSION_TTL_MS = 15 * 60 * 1000

const runtime = {
  apiBase: process.env.API_BASE_URL ?? DEFAULT_API_BASE,
  watchPaths: process.env.WATCH_PATHS ?? '.',
  agentId: process.env.AGENT_ID ?? '',
  agentToken: process.env.AGENT_TOKEN ?? '',
  serverPublicKey: process.env.SERVER_PUBLIC_KEY ?? '',
  hmacSecret: process.env.HMAC_SECRET ?? '',
  ownerAccessToken: process.env.OWNER_ACCESS_TOKEN ?? '',
  ownerUsername: process.env.OWNER_USERNAME ?? '',
  accessToken: '',
  refreshToken: '',
  tokenExpiry: 0,
}

async function readState() {
  try {
    const raw = await fs.readFile(STATE_FILE, 'utf8')
    return JSON.parse(raw)
  } catch {
    return {}
  }
}

async function writeState(next) {
  try {
    await fs.writeFile(STATE_FILE, JSON.stringify(next, null, 2), 'utf8')
  } catch (err) {
    logger.warn(`[Transport] Nao foi possivel persistir estado local: ${err.message}`)
  }
}

function syncState(partial) {
  Object.assign(runtime, partial)
  return runtime
}

export function getRuntime() {
  return { ...runtime }
}

export async function configureRuntime(partial) {
  syncState(partial)
  refreshHttpBase()
  await writeState(runtime)
  return getRuntime()
}

const http = axios.create({
  baseURL: runtime.apiBase,
  timeout: 10_000,
  headers: { 'Content-Type': 'application/json' },
})

function normalizeApiBase(candidate) {
  const raw = String(candidate ?? '').trim().replace(/\/+$/, '')
  if (!raw) {
    return ''
  }

  try {
    const url = new URL(raw)
    if (!url.pathname || url.pathname === '/') {
      url.pathname = '/api/v1'
    }
    return url.toString().replace(/\/+$/, '')
  } catch {
    return ''
  }
}

async function probeApiBase(candidate) {
  const normalized = normalizeApiBase(candidate)
  if (!normalized) {
    return null
  }

  try {
    const res = await axios.get(`${normalized}/ping`, {
      timeout: 2000,
      headers: { Accept: 'application/json' },
      validateStatus: () => true,
    })
    return res.status === 200 ? normalized : null
  } catch {
    return null
  }
}

async function resolveApiBase() {
  const candidates = [
    process.env.API_BASE_URL,
    runtime.apiBase,
    DEFAULT_API_BASE,
    'http://127.0.0.1:8080/api/v1',
  ]

  for (const candidate of candidates) {
    const healthy = await probeApiBase(candidate)
    if (healthy) {
      return healthy
    }
  }

  return normalizeApiBase(process.env.API_BASE_URL) || DEFAULT_API_BASE
}

function refreshHttpBase() {
  http.defaults.baseURL = runtime.apiBase
  http.defaults.headers.common['Content-Type'] = 'application/json'
}

function randomId(prefix) {
  const uuid = globalThis.crypto?.randomUUID?.()
  return `${prefix}_${uuid ? uuid.slice(0, 8) : Math.random().toString(36).slice(2, 10)}`
}

function isWireEnvelope(value) {
  return Boolean(
    value &&
    typeof value === 'object' &&
    typeof value.data === 'string' &&
    typeof value.checksum === 'string' &&
    typeof value.signature === 'string',
  )
}

function stripInternalEnvelopeFields(envelope) {
  if (!envelope || typeof envelope !== 'object') {
    return envelope
  }

  const { __rawPayload, ...publicEnvelope } = envelope
  return publicEnvelope
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

async function loadPersistedRuntime() {
  const persisted = await readState()
  const envWatchPaths = process.env.WATCH_PATHS ?? runtime.watchPaths
  const persistedWatchPaths = persisted.watchPaths ?? ''
  const workspaceChanged =
    cleanWatchPaths(persistedWatchPaths) &&
    cleanWatchPaths(persistedWatchPaths) !== cleanWatchPaths(envWatchPaths)

  const apiBase = (await resolveApiBase()) || runtime.apiBase

  syncState({
    ...persisted,
    apiBase,
    watchPaths: envWatchPaths,
    agentId: workspaceChanged ? '' : (persisted.agentId ?? runtime.agentId),
    agentToken: workspaceChanged ? '' : (persisted.agentToken ?? runtime.agentToken),
    serverPublicKey: persisted.serverPublicKey ?? runtime.serverPublicKey,
    hmacSecret: persisted.hmacSecret ?? runtime.hmacSecret,
    ownerAccessToken: runtime.ownerAccessToken || persisted.ownerAccessToken,
    ownerUsername: runtime.ownerUsername || persisted.ownerUsername,
    accessToken: workspaceChanged ? '' : (persisted.accessToken ?? runtime.accessToken),
    refreshToken: workspaceChanged ? '' : (persisted.refreshToken ?? runtime.refreshToken),
    tokenExpiry: workspaceChanged ? 0 : (persisted.tokenExpiry ?? runtime.tokenExpiry),
  })
  refreshHttpBase()
}

async function remoteRequest(method, url, data, config = {}) {
  const res = await http.request({ method, url, data, ...config })
  return res.data
}

async function ensureBootstrap() {
  await loadPersistedRuntime()

  const envWatchPaths = process.env.WATCH_PATHS ?? runtime.watchPaths
  const envOwnerUsername = String(process.env.OWNER_USERNAME ?? runtime.ownerUsername ?? '').trim()
  const envOwnerAccessToken = String(process.env.OWNER_ACCESS_TOKEN ?? runtime.ownerAccessToken ?? '').trim()
  const workspaceChanged = cleanWatchPaths(runtime.watchPaths) !== cleanWatchPaths(envWatchPaths)
  const ownerChanged =
    String(runtime.ownerUsername ?? '').trim().toLowerCase() !== envOwnerUsername.toLowerCase() ||
    String(runtime.ownerAccessToken ?? '').trim() !== envOwnerAccessToken

  if (workspaceChanged || ownerChanged) {
    runtime.agentId = ''
    runtime.agentToken = ''
    runtime.accessToken = ''
    runtime.refreshToken = ''
    runtime.tokenExpiry = 0
  }

  if (!runtime.ownerAccessToken) {
    const message = 'Agent bloqueado: faca login na extensao do Sentinela antes de iniciar o monitoramento.'
    logger.error(`[Transport] ${message}`)
    throw new Error(message)
  }

  const serverMaterial = await remoteRequest('GET', '/server/public-key')
  await configureRuntime({
    apiBase: runtime.apiBase,
    watchPaths: envWatchPaths,
    serverPublicKey: serverMaterial.publicKey,
  })

  if (!runtime.agentId || !runtime.agentToken) {
    const registration = await registerAgent({
      name: os.hostname(),
      environment: process.env.ENVIRONMENT ?? 'DEVELOPMENT',
      watch_paths: process.env.WATCH_PATHS ?? '.',
    })

    await configureRuntime({
      apiBase: runtime.apiBase,
      watchPaths: envWatchPaths,
      agentId: registration.agentId,
      agentToken: registration.agent_token,
      serverPublicKey: registration.publicKey,
      hmacSecret: registration.hmacSecret,
      ownerUsername: registration.ownerUsername ?? runtime.ownerUsername,
    })

    logger.info(`[Transport] Bootstrap concluido. AGENT_ID=${registration.agentId}`)
  }
  return getRuntime()
}

async function ensureAuthenticated() {
  await ensureBootstrap()
  const now = Date.now()
  if (runtime.accessToken && now < runtime.tokenExpiry - 60_000) return

  if (runtime.refreshToken) {
    try {
      await refreshJWT()
      return
    } catch (err) {
      logger.warn(`[Transport] Refresh falhou: ${err.message}`)
    }
  }

  await loginAgent()
}

async function loginAgent() {
  try {
    const data = await remoteRequest('POST', '/auth/token', {
      agent_id: runtime.agentId,
      agent_token: runtime.agentToken,
      timestamp: new Date().toISOString(),
    })

    await configureRuntime({
      watchPaths: process.env.WATCH_PATHS ?? runtime.watchPaths,
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
      tokenExpiry: Date.now() + (data.expires_in ?? 900) * 1000,
    })

    logger.info('[Transport] Autenticado com sucesso (JWT obtido)')
    return
  } catch (err) {
    if (err.response?.status !== 401) {
      throw err
    }

    logger.warn('[Transport] Agente nao reconhecido pelo servidor - registrando novamente')
    const registration = await registerAgent({
      name: os.hostname(),
      environment: process.env.ENVIRONMENT ?? 'DEVELOPMENT',
      watch_paths: process.env.WATCH_PATHS ?? '.',
    })

    await configureRuntime({
      watchPaths: process.env.WATCH_PATHS ?? runtime.watchPaths,
      agentId: registration.agentId,
      agentToken: registration.agent_token,
      serverPublicKey: registration.publicKey,
      hmacSecret: registration.hmacSecret,
    })

    const retry = await remoteRequest('POST', '/auth/token', {
      agent_id: runtime.agentId,
      agent_token: runtime.agentToken,
      timestamp: new Date().toISOString(),
    })

    await configureRuntime({
      watchPaths: process.env.WATCH_PATHS ?? runtime.watchPaths,
      accessToken: retry.access_token,
      refreshToken: retry.refresh_token,
      tokenExpiry: Date.now() + (retry.expires_in ?? 900) * 1000,
    })

    logger.info('[Transport] Autenticado com sucesso apos re-registro')
  }
}

async function refreshJWT() {
  const data = await remoteRequest('POST', '/auth/refresh', {
    refresh_token: runtime.refreshToken,
  }, {
    headers: { 'X-Agent-Token': runtime.agentToken },
  })

  await configureRuntime({
    watchPaths: process.env.WATCH_PATHS ?? runtime.watchPaths,
    accessToken: data.access_token,
    refreshToken: data.refresh_token ?? runtime.refreshToken,
    tokenExpiry: Date.now() + (data.expires_in ?? 900) * 1000,
  })

  logger.info('[Transport] JWT renovado com sucesso')
}

export async function registerAgent(registrationData) {
  const headers = {}
  if (runtime.ownerAccessToken) {
    headers.Authorization = `Bearer ${runtime.ownerAccessToken}`
  }

  const data = await remoteRequest('POST', '/agents/register', {
    ...registrationData,
    owner_username: runtime.ownerUsername || registrationData.owner_username || '',
    owner_access_token: runtime.ownerAccessToken || registrationData.owner_access_token || '',
  }, { headers })
  logger.info(`[Transport] Agente registrado: ${data.agentId}`)
  return data
}

export async function sendAlert(envelope, options = {}) {
  const fromBuffer = Boolean(options.fromBuffer)
  const retryOnRsaError = options.retryOnRsaError !== false
  const rawPayloadJson = typeof envelope?.__rawPayload === 'string' ? envelope.__rawPayload : ''
  let rawPayload = null
  if (rawPayloadJson) {
    try {
      rawPayload = JSON.parse(rawPayloadJson)
    } catch (err) {
      logger.warn(`[Transport] __rawPayload invalido - usando envelope original: ${err.message}`)
      rawPayload = isWireEnvelope(envelope) ? null : envelope
    }
  } else {
    rawPayload = isWireEnvelope(envelope) ? null : envelope
  }
  let payloadEnvelope = isWireEnvelope(envelope) ? stripInternalEnvelopeFields(envelope) : null

  try {
    await ensureAuthenticated()
  } catch (err) {
    logger.error(`[Transport] Falha de autenticação - ${err.message}`)
    if (!fromBuffer) {
      alertBuffer.enqueue(rawPayload ?? envelope)
      return
    }
    throw err
  }

  if (!payloadEnvelope) {
    payloadEnvelope = buildEncryptedEnvelope(rawPayload ?? envelope, runtime.serverPublicKey, runtime.hmacSecret)
  }

  try {
    const res = await http.post('/alerts', stripInternalEnvelopeFields(payloadEnvelope), {
      headers: {
        Authorization: `Bearer ${runtime.accessToken}`,
        'X-Agent-Token': runtime.agentToken,
        'X-Request-ID': generateRequestId(),
      },
    })

    if (res.status === 200) {
      logger.debug('[Transport] Alerta duplicado ignorado')
    } else {
      logger.info(`[Transport] Alerta enviado. ID: ${res.data?.id ?? res.data?.alert_id ?? 'n/a'}`)
    }

    return res.data
  } catch (err) {
    const status = err.response?.status
    if (status === 401) {
      logger.warn('[Transport] 401 - Forcando reautenticacao')
      runtime.accessToken = ''
      if (!fromBuffer) {
        alertBuffer.enqueue(rawPayload ?? payloadEnvelope)
        return
      }
      throw err
    }
    if (status === 400 && retryOnRsaError && /Payload RSA invalido/i.test(String(err.response?.data?.message ?? ''))) {
      logger.warn('[Transport] RSA invalido - renovando chave publica e reenviando')
      if (!rawPayload) {
        throw err
      }

      await ensureBootstrap()
      const rebuilt = buildEncryptedEnvelope(rawPayload, runtime.serverPublicKey, runtime.hmacSecret)
      return sendAlert(rebuilt, { ...options, retryOnRsaError: false, fromBuffer })
    }
    if (status === 409) {
      logger.debug('[Transport] 409 - Duplicado descartado')
      return err.response?.data ?? null
    }
    if (status === 429) {
      const retryAfter = parseInt(err.response.headers['retry-after'] ?? '60', 10)
      logger.warn(`[Transport] 429 Rate limit - aguardando ${retryAfter}s`)
      if (!fromBuffer) {
        await sleep(retryAfter * 1000)
        alertBuffer.enqueue(rawPayload ?? payloadEnvelope)
        return
      }
      throw err
    }
    logger.warn(`[Transport] Falha no envio (${status ?? 'rede'}) - ${fromBuffer ? 'repassando para buffer' : 'enfileirando para retry'}`)
    if (!fromBuffer) {
      alertBuffer.enqueue(rawPayload ?? payloadEnvelope)
      return
    }
    throw err
  }
}

export async function uploadAlertBackup(alertId, backupData = {}) {
  await ensureAuthenticated()

  if (!alertId) {
    return null
  }

  const payload = {
    backupCreated: Boolean(backupData.backupCreated ?? true),
    backupPath: String(backupData.backupPath ?? ''),
    backupContent: String(backupData.backupContent ?? ''),
    savedAt: new Date().toISOString(),
  }

  const res = await http.post(`/alerts/${alertId}/backup`, payload, {
    headers: {
      Authorization: `Bearer ${runtime.accessToken}`,
      'X-Agent-Token': runtime.agentToken,
      'X-Request-ID': generateRequestId(),
    },
  })

  return res.data
}

export async function getAgentStatus(agentId = runtime.agentId) {
  await ensureAuthenticated()
  const data = await remoteRequest('GET', `/agents/${agentId}/status`, null, {
    headers: { Authorization: `Bearer ${runtime.accessToken}` },
  })
  return data
}

export async function getServerPublicKey() {
  await ensureBootstrap()
  return {
    publicKey: runtime.serverPublicKey,
    agentId: runtime.agentId,
    agentToken: runtime.agentToken,
  }
}

function generateRequestId() {
  return globalThis.crypto?.randomUUID?.() ?? randomId('req')
}

function cleanWatchPaths(value) {
  return String(value ?? '')
    .replace(/\\/g, '/')
    .replace(/\/+/g, '/')
    .trim()
    .toLowerCase()
}

alertBuffer.init((envelope) => sendAlert(envelope, { fromBuffer: true }))

