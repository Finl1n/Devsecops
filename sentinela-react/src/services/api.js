export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? '/api/v1'

const SESSION_KEY = 'sentinela.local.session.v1'
let requestController = new AbortController()

function safeRead(key, fallback) {
  try {
    const raw = window.sessionStorage.getItem(key)
    return raw ? JSON.parse(raw) : fallback
  } catch {
    return fallback
  }
}

function safeWrite(key, value) {
  try {
    window.sessionStorage.setItem(key, JSON.stringify(value))
  } catch {
    // Ignore storage failures.
  }
}

function normalizeBackupRecord(record) {
  if (!record || typeof record !== 'object') {
    return null
  }

  const backupCreated = Boolean(record.backupCreated ?? record.backup_created)
  const backupPath = String(record.backupPath ?? record.backup_path ?? '')
  const backupContent = String(record.backupContent ?? record.backup_content ?? '')

  if (!backupCreated && !backupPath && !backupContent) {
    return null
  }

  return {
    backupCreated,
    backupPath,
    backupContent,
    savedAt: record.savedAt ?? record.saved_at ?? new Date().toISOString(),
  }
}

function normalizeBackupStore(store) {
  if (!store || typeof store !== 'object' || Array.isArray(store)) {
    return {}
  }

  return Object.entries(store).reduce((acc, [alertId, record]) => {
    const normalized = normalizeBackupRecord(record)
    if (normalized) {
      acc[alertId] = normalized
    }
    return acc
  }, {})
}

function getSession() {
  return safeRead(SESSION_KEY, null)
}

function getAuthHeaders() {
  const session = getSession()
  const accessToken = String(session?.accessToken ?? '').trim()
  return accessToken ? { Authorization: `Bearer ${accessToken}` } : {}
}

function clearSession() {
  requestController.abort()
  requestController = new AbortController()
  try {
    window.sessionStorage.removeItem(SESSION_KEY)
  } catch {
    // Ignore.
  }
}

async function request(path, options = {}) {
  const { _retry, ...requestOptions } = options
  let res
  try {
    res = await fetch(`${API_BASE_URL}${path}`, {
      credentials: 'include',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        ...getAuthHeaders(),
        ...(requestOptions.headers ?? {}),
      },
      signal: requestOptions.signal ?? requestController.signal,
      ...requestOptions,
    })
  } catch (err) {
    if (err?.name === 'AbortError') {
      throw new Error('Requisicao cancelada durante a troca de conta')
    }
    throw new Error('Servidor indisponivel. Confirme que o backend esta ativo na porta 8080')
  }

  const text = await res.text()
  let data = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = { message: text }
    }
  }

  if (!res.ok) {
    if (res.status === 401 && !_retry) {
      const session = getSession()
      const refreshToken = String(session?.refreshToken ?? '').trim()
      if (refreshToken) {
        try {
          await api.refresh(refreshToken)
          return request(path, { ...requestOptions, _retry: true })
        } catch {
          clearSession()
        }
      }
    }

    const message = res.status >= 500
      ? 'Servidor indisponivel. Confirme que o backend esta ativo na porta 8080'
      : data?.message ?? data?.error ?? `HTTP ${res.status}`
    throw new Error(message)
  }

  return data
}

function formatDate(value) {
  if (!value) return '-'
  return new Intl.DateTimeFormat('pt-BR', {
    dateStyle: 'short',
    timeStyle: 'medium',
  }).format(new Date(value))
}

function formatRelative(value) {
  const diffMs = Date.now() - new Date(value).getTime()
  const mins = Math.max(0, Math.round(diffMs / 60000))
  if (mins < 1) return 'agora'
  if (mins < 60) return `ha ${mins}min`
  return `ha ${Math.round(mins / 60)}h`
}

function detectProjectKeyFromPath(filePath) {
  const parts = String(filePath ?? '')
    .replace(/\\/g, '/')
    .split('/')
    .filter(Boolean)

  if (parts.length === 0) return 'projeto'

  const anchors = new Set(['src', 'app', 'features', 'shared', 'pages', 'components', 'modules', 'public', 'environments'])
  const lower = parts.map(part => part.toLowerCase())
  const anchorIndex = lower.findIndex((part, index) => anchors.has(part) && index > 0)
  if (anchorIndex > 0) return parts[anchorIndex - 1]

  return parts[parts.length - 2] ?? parts[parts.length - 1] ?? 'projeto'
}

export function mapAlert(alert) {
  const remediation = alert.remediation ?? 'SCANNED'
  const remediationActor = alert.remediationActor ?? 'none'
  const backupCreated = Boolean(alert.backupCreated)
  return {
    id: alert.id,
    severity: alert.severity,
    rule: alert.ruleId,
    preview: alert.secretPreview,
    file: alert.filePath,
    project: detectProjectKeyFromPath(alert.filePath),
    agent: alert.agentId,
    time: formatDate(alert.eventTime ?? alert.createdAt),
    status: alert.status,
    line: alert.lineNumber ?? '-',
    remediation,
    remediationActor,
    backupCreated,
    backupPath: alert.backupPath ?? '',
    backupContent: alert.backupContent ?? '',
    remediated: remediation === 'REMEDIATED',
  }
}

export function mapAlertForAccount(alert, backupOverride = null) {
  const backup = normalizeBackupRecord(backupOverride)
  const mapped = mapAlert(alert)
  return {
    ...mapped,
    backupCreated: backup?.backupCreated ?? mapped.backupCreated,
    backupPath: backup?.backupPath ?? mapped.backupPath,
    backupContent: backup?.backupContent ?? mapped.backupContent,
  }
}

export function mapAgentStatus(agent) {
  return {
    id: agent.agentId,
    env: agent.environment,
    hostname: agent.name ?? agent.agentId,
    online: Boolean(agent.active),
    cpu: agent.cpuUsagePct ?? 0,
    alerts: agent.bufferPending ?? 0,
    last: agent.lastSeen ? formatRelative(agent.lastSeen) : 'sem contato',
  }
}

export const api = {
  register: async (username, password) => {
    const data = await request('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    })

    const session = {
      loggedIn: true,
      username: data.username ?? username,
      accessToken: data.accessToken ?? data.access_token ?? '',
      refreshToken: data.refreshToken ?? data.refresh_token ?? '',
      expiresAt: data.expiresAt ?? new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    }

    safeWrite(SESSION_KEY, session)
    return session
  },
  login: async (username, password) => {
    const data = await request('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    })

    const session = {
      loggedIn: true,
      username: data.username ?? username,
      accessToken: data.accessToken ?? data.access_token ?? '',
      refreshToken: data.refreshToken ?? data.refresh_token ?? '',
      expiresAt: data.expiresAt ?? new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    }

    safeWrite(SESSION_KEY, session)
    return session
  },
  getUserBackups: async () => {
    const data = await request('/users/me/backups')
    return normalizeBackupStore(data?.backups ?? data ?? {})
  },
  saveUserBackups: async (backups) => {
    const normalized = normalizeBackupStore(backups)
    const data = await request('/users/me/backups', {
      method: 'PUT',
      body: JSON.stringify(normalized),
    })
    return normalizeBackupStore(data?.backups ?? data ?? normalized)
  },
  mergeUserBackup: async (alertId, backupRecord) => {
    const normalized = normalizeBackupRecord(backupRecord)
    if (!normalized) {
      return api.getUserBackups()
    }

    const current = await api.getUserBackups()
    const next = {
      ...current,
      [alertId]: normalized,
    }
    return api.saveUserBackups(next)
  },
  refresh: async (refreshToken) => {
    const data = await request('/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refresh_token: refreshToken }),
    })
    const current = safeRead(SESSION_KEY, null)

    const session = {
      loggedIn: true,
      username: data.username ?? current?.username ?? '',
      accessToken: data.accessToken ?? data.access_token ?? '',
      refreshToken: data.refreshToken ?? data.refresh_token ?? refreshToken ?? '',
      expiresAt: data.expiresAt ?? new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    }

    safeWrite(SESSION_KEY, session)
    return session
  },
  createAlertStreamTicket: async () => request('/stream/alerts/ticket', {
    method: 'POST',
  }),
  getDashboardSummary: () => request('/dashboard/summary'),
  getAlerts: (params = {}) => {
    const search = new URLSearchParams({ page: '0', size: '200', ...params })
    return request(`/alerts?${search.toString()}`)
  },
  getAllAlerts: async (params = {}) => {
    const firstPage = await api.getAlerts({ ...params, page: '0', size: '200' })
    const content = Array.isArray(firstPage?.content) ? [...firstPage.content] : []
    const totalPages = Number(firstPage?.totalPages ?? 1)

    for (let page = 1; page < totalPages; page += 1) {
      const nextPage = await request(`/alerts?${new URLSearchParams({ page: String(page), size: '200', ...params }).toString()}`)
      if (Array.isArray(nextPage?.content)) {
        content.push(...nextPage.content)
      }
    }

    return {
      ...firstPage,
      content,
      totalElements: Number(firstPage?.totalElements ?? content.length),
      totalPages,
    }
  },
  updateAlert: (id, status, resolutionNote = 'Resolvido pelo dashboard') => request(`/alerts/${id}`, {
    method: 'PUT',
    body: JSON.stringify({ status, resolutionNote }),
  }),
  registerAgent: (name, environment) => request('/agents/register', {
    method: 'POST',
    body: JSON.stringify({ name, environment }),
  }),
  getAgentStatus: (id) => request(`/agents/${id}/status`),
  getAgents: () => request('/agents'),
  getRules: () => request('/rules'),
  getAuditLogs: () => request('/audit/logs'),
  getSession,
  logout: () => clearSession(),
}
