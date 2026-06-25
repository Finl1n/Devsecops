import { useState, useEffect, useCallback, useRef } from 'react'
import { API_BASE_URL, api, mapAgentStatus, mapAlertForAccount } from './services/api.js'

/* ═══════════════════════════════════════════════════════════
   SENTINELA DEVSECOPS — FRONTEND v1.0  (React 18 + Vite)
   Responsável: João Paulo Souza dos Santos
   Segurança: JWT HttpOnly Cookie, sem localStorage, Data Masking
═══════════════════════════════════════════════════════════ */

// ── DESIGN TOKENS ──────────────────────────────────────────
const C = {
  bg:'#05070B', surface:'#0D1017', surface2:'#111522', surface3:'#161A28',
  border:'#1C2233', border2:'#2A3150', text:'#F0F4FF',
  muted:'#7480A8', muted2:'#AAB3D0',
  accent:'#13E5C6', blue:'#4B8CFF', purple:'#7C62FF',
  red:'#FF4D6D', orange:'#FF9B47', yellow:'#FFD45C',
}

// ── HELPERS ─────────────────────────────────────────────────
const envColor = e => ({ PRODUCTION:C.red, STAGING:C.yellow, DEVELOPMENT:C.blue }[e] ?? C.muted2)

const actionColor = a => ({
  ALERT_CREATED:C.red, ALERT_RESOLVED:C.accent,
  ALERT_IGNORED:C.muted2, USER_LOGIN:C.blue, USER_REGISTERED:C.purple, AGENT_REGISTERED:C.purple,
}[a] ?? C.muted2)

const sevStyle = s => ({
  CRITICAL:{ bg:'rgba(255,77,106,.15)',  color:C.red,    dot:C.red    },
  HIGH:    { bg:'rgba(255,154,60,.15)',  color:C.orange, dot:C.orange },
  MEDIUM:  { bg:'rgba(255,209,102,.12)', color:C.yellow, dot:C.yellow },
  LOW:     { bg:'rgba(107,112,153,.15)', color:C.muted2, dot:C.muted2 },
}[s] ?? { bg:'transparent', color:C.muted2, dot:C.muted2 })

const statusStyle = s => ({
  OPEN:    { bg:'rgba(255,77,106,.12)',  color:C.red    },
  RESOLVED:{ bg:'rgba(0,229,176,.10)',   color:C.accent },
  IGNORED: { bg:'rgba(107,112,153,.12)', color:C.muted2 },
}[s] ?? { bg:'transparent', color:C.muted2 })

const remediationStyle = s => ({
  REMEDIATED: { bg:'rgba(0,229,176,.12)', color:C.accent, label:'Alterado pelo Sentinela' },
  SCANNED:    { bg:'rgba(77,142,255,.12)', color:C.blue,   label:'Somente detectado' },
}[s] ?? { bg:'rgba(107,112,153,.12)', color:C.muted2, label:String(s ?? 'SCANNED') })

const backupStyle = s => ({
  true: { bg:'rgba(255,209,102,.12)', color:C.yellow, label:'Backup criado' },
  false: { bg:'rgba(107,112,153,.12)', color:C.muted2, label:'Sem backup' },
}[String(Boolean(s))])

const RULE_POLICIES = {
  PRIVATE_KEY_005: {
    backup: true,
    remediation: false,
    reason: 'Backup permitido para auditoria, mas a remediacao automatica fica bloqueada.',
  },
}

function getRulePolicy(ruleId) {
  return RULE_POLICIES[ruleId] ?? {
    backup: true,
    remediation: true,
    reason: 'Politica padrao permite backup e remediacao.',
  }
}

const policyStyle = allowed => ({
  bg: allowed ? 'rgba(0,229,176,.12)' : 'rgba(255,77,106,.12)',
  color: allowed ? C.accent : C.red,
  label: allowed ? 'Permitido' : 'Bloqueado',
})

const PROJECT_SOURCE_SKIP = new Set([
  'node_modules',
  'dist',
  'build',
  'out',
  'coverage',
  '.angular',
  '.cache',
])

const PROJECT_ANCHORS = new Set([
  'src',
  'app',
  'features',
  'shared',
  'pages',
  'components',
  'modules',
  'public',
  'environments',
])

function splitPathParts(filePath) {
  return String(filePath ?? '')
    .replace(/\\/g, '/')
    .split('/')
    .filter(Boolean)
}

function detectProjectKey(filePath) {
  const parts = splitPathParts(filePath)
  if (parts.length === 0) return 'projeto'

  const lower = parts.map(part => part.toLowerCase())
  const anchorIndex = lower.findIndex((part, index) => PROJECT_ANCHORS.has(part) && index > 0)
  if (anchorIndex > 0) {
    return parts[anchorIndex - 1]
  }

  return parts[parts.length - 2] ?? parts[parts.length - 1] ?? 'projeto'
}

function getProjectRelativeParts(filePath, projectKey) {
  const parts = splitPathParts(filePath)
  const lower = parts.map(part => part.toLowerCase())
  const keyIndex = lower.lastIndexOf(String(projectKey ?? '').toLowerCase())

  if (keyIndex >= 0) {
    return parts.slice(keyIndex + 1)
  }

  return parts.slice(-2)
}

function isNoisePath(filePath) {
  const lowered = String(filePath ?? '').toLowerCase()
  return lowered.includes('/node_modules/')
    || lowered.includes('\\node_modules\\')
    || lowered.includes('/dist/')
    || lowered.includes('\\dist\\')
    || lowered.includes('/build/')
    || lowered.includes('\\build\\')
    || lowered.includes('/coverage/')
    || lowered.includes('\\coverage\\')
}

function buildProjectCatalog(alerts) {
  const buckets = new Map()

  for (const alert of alerts) {
    const key = detectProjectKey(alert.file)
    const entry = buckets.get(key) ?? { key, count: 0, files: new Set(), alerts: [] }
    entry.count += 1
    entry.files.add(alert.file)
    entry.alerts.push(alert)
    buckets.set(key, entry)
  }

  return [...buckets.values()].map(entry => {
    const projectAlerts = entry.alerts
    const sourceAlerts = projectAlerts.filter(alert => !isNoisePath(alert.file))
    const focusAlerts = sourceAlerts.length ? sourceAlerts : projectAlerts

    const folderCounts = focusAlerts.reduce((acc, alert) => {
      const relativeParts = getProjectRelativeParts(alert.file, entry.key)
        .filter(Boolean)
        .filter(part => !PROJECT_SOURCE_SKIP.has(part.toLowerCase()))

      const folderLabel =
        relativeParts.length >= 4 && relativeParts[0]?.toLowerCase() === 'src' && relativeParts[1]?.toLowerCase() === 'app' && relativeParts[2]?.toLowerCase() === 'features'
          ? `src/app/features/${relativeParts[3]}`
          : relativeParts.length >= 3 && relativeParts[0]?.toLowerCase() === 'src' && relativeParts[1]?.toLowerCase() === 'app'
            ? `src/app/${relativeParts[2]}`
            : relativeParts.length >= 2
              ? `${relativeParts[0]}/${relativeParts[1]}`
              : relativeParts[0] ?? '(raiz)'

      acc[folderLabel] = (acc[folderLabel] ?? 0) + 1
      return acc
    }, {})

    const extensionCounts = focusAlerts.reduce((acc, alert) => {
      const fileName = splitPathParts(alert.file).at(-1) ?? ''
      const match = fileName.match(/\.([^.]+)$/)
      const ext = match ? match[1].toLowerCase() : '(sem ext)'
      acc[ext] = (acc[ext] ?? 0) + 1
      return acc
    }, {})

    const stack = []
    if (extensionCounts.ts || extensionCounts.tsx) stack.push('TypeScript')
    if (extensionCounts.html) stack.push('HTML')
    if (extensionCounts.scss || extensionCounts.css) stack.push('SCSS/CSS')
    if (focusAlerts.some(alert => splitPathParts(alert.file).some(part => part.toLowerCase() === 'src'))) stack.unshift('Angular')

    const topFolders = Object.entries(folderCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([name, count]) => ({ name, count }))

    const topFiles = [...new Set(focusAlerts.map(alert => alert.file))]
      .slice(0, 4)

    return {
      key: entry.key,
      name: entry.key,
      alerts: projectAlerts.length,
      files: entry.files.size,
      stack: stack.length ? stack.join(' + ') : 'Stack não inferida',
      topFolders,
      topFiles,
      focusAlerts,
    }
  }).sort((a, b) => b.alerts - a.alerts)
}

function inferProjectOverview(alerts, selectedProjectKey = 'ALL') {
  const catalog = buildProjectCatalog(alerts)
  if (catalog.length === 0) {
    return {
      key: 'projeto',
      name: 'projeto',
      alerts: 0,
      files: 0,
      stack: 'Stack não inferida',
      topFolders: [],
      topFiles: [],
      focusAlerts: [],
      catalog: [],
    }
  }

  const selected = selectedProjectKey === 'ALL'
    ? catalog[0]
    : catalog.find(project => project.key === selectedProjectKey) ?? catalog[0]

  return {
    ...selected,
    catalog,
  }
}

function csvEscape(value) {
  const text = String(value ?? '')
  return `"${text.replace(/"/g, '""')}"`
}

function slugify(value) {
  return String(value ?? 'projeto')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60) || 'projeto'
}

function downloadCsv(filename, content) {
  const blob = new Blob([content], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

function buildAlertsCsv(alerts, project) {
  const generatedAt = new Date().toISOString()
  const lines = []

  lines.push(['Projeto', project.name].map(csvEscape).join(','))
  lines.push(['Workspace', 'clinica-integrado'].map(csvEscape).join(','))
  lines.push(['Gerado em', generatedAt].map(csvEscape).join(','))
  lines.push(['Alertas exportados', alerts.length].map(csvEscape).join(','))
  lines.push(['Stack inferida', project.stack].map(csvEscape).join(','))
  lines.push(['Pastas mais afetadas', project.topFolders.map(folder => `${folder.name} (${folder.count})`).join(' | ')].map(csvEscape).join(','))
  lines.push('')
  lines.push([
    'alert_id',
    'severity',
    'status',
    'rule_id',
    'preview',
    'file_path',
    'project',
    'line',
    'agent_id',
    'detected_at',
    'remediation',
    'backup_created',
    'backup_path',
  ].join(','))

  for (const alert of alerts) {
    lines.push([
      alert.id,
      alert.severity,
      alert.status,
      alert.rule,
      alert.preview,
      alert.file,
      alert.project ?? project.name,
      alert.line,
      alert.agent,
      alert.time,
      alert.remediation ?? 'SCANNED',
      alert.backupCreated ? 'true' : 'false',
      alert.backupPath ?? '',
    ].map(csvEscape).join(','))
  }

  return lines.join('\r\n')
}

function deriveFreshSummary(alerts, agents, fallbackSummary = null) {
  const alertsTotal = alerts.length
  const openAlerts = alerts.filter(a => a.status === 'OPEN').length
  const resolvedAlerts = alerts.filter(a => a.status === 'RESOLVED').length
  const ignoredAlerts = alerts.filter(a => a.status === 'IGNORED').length
  const bySeverity = {
    CRITICAL: alerts.filter(a => a.severity === 'CRITICAL').length,
    HIGH: alerts.filter(a => a.severity === 'HIGH').length,
    MEDIUM: alerts.filter(a => a.severity === 'MEDIUM').length,
    LOW: alerts.filter(a => a.severity === 'LOW').length,
  }

  return {
    alertsTotal,
    openAlerts,
    resolvedAlerts,
    ignoredAlerts,
    agentsOnline: agents.filter(a => a.online).length,
    agentsTotal: agents.length,
    avgDetectionMs: fallbackSummary?.avgDetectionMs ?? 0,
    falsePositivePct: fallbackSummary?.falsePositivePct ?? 0,
    avgCpuUsagePct: fallbackSummary?.avgCpuUsagePct ?? 0,
    bySeverity,
  }
}

const RECENT_ACCOUNTS_KEY = 'sentinela.local.recent.accounts.v1'

function loadRecentAccounts() {
  try {
    const raw = window.localStorage.getItem(RECENT_ACCOUNTS_KEY)
    const parsed = raw ? JSON.parse(raw) : []
    return Array.isArray(parsed)
      ? parsed.filter(item => typeof item === 'string' && item.trim()).slice(0, 5)
      : []
  } catch {
    return []
  }
}

function saveRecentAccounts(accounts) {
  try {
    window.localStorage.setItem(RECENT_ACCOUNTS_KEY, JSON.stringify(accounts.slice(0, 5)))
  } catch {
    // Ignore storage failures.
  }
}

function rememberRecentAccount(username) {
  const clean = String(username ?? '').trim()
  if (!clean) return loadRecentAccounts()

  const next = [clean, ...loadRecentAccounts().filter(item => item !== clean)]
  saveRecentAccounts(next)
  return next
}

// ── ATOMS ────────────────────────────────────────────────────
const SevBadge = ({ s }) => {
  const st = sevStyle(s)
  return (
    <span style={{ display:'inline-flex', alignItems:'center', gap:4, fontSize:10.5,
      fontFamily:'JetBrains Mono,monospace', fontWeight:700, padding:'3px 9px',
      borderRadius:4, background:st.bg, color:st.color, whiteSpace:'nowrap' }}>
      <span style={{ width:5, height:5, borderRadius:'50%', background:st.dot,
        boxShadow: s==='CRITICAL'?`0 0 4px ${C.red}`:'none', flexShrink:0 }} />
      {s}
    </span>
  )
}

const StatusBadge = ({ s }) => {
  const st = statusStyle(s)
  return (
    <span style={{ fontSize:10.5, fontFamily:'JetBrains Mono,monospace', fontWeight:700,
      padding:'2px 8px', borderRadius:4, background:st.bg, color:st.color }}>
      {s}
    </span>
  )
}

const RemediationBadge = ({ s }) => {
  const st = remediationStyle(s)
  return (
    <span style={{ fontSize:10.5, fontFamily:'JetBrains Mono,monospace', fontWeight:700,
      padding:'2px 8px', borderRadius:4, background:st.bg, color:st.color }}>
      {st.label}
    </span>
  )
}

const BackupBadge = ({ s }) => {
  const st = backupStyle(s)
  return (
    <span style={{ fontSize:10.5, fontFamily:'JetBrains Mono,monospace', fontWeight:700,
      padding:'2px 8px', borderRadius:4, background:st.bg, color:st.color }}>
      {st.label}
    </span>
  )
}

const PolicyBadge = ({ allowed }) => {
  const st = policyStyle(allowed)
  return (
    <span style={{ fontSize:10.5, fontFamily:'JetBrains Mono,monospace', fontWeight:700,
      padding:'2px 8px', borderRadius:4, background:st.bg, color:st.color }}>
      {st.label}
    </span>
  )
}

const Panel = ({ children, style }) => (
  <div style={{ border:`1px solid ${C.border}`,
    borderRadius:16, overflow:'hidden',
    boxShadow:'0 18px 60px rgba(0,0,0,.32)',
    backdropFilter:'blur(16px)',
    background:'linear-gradient(180deg, rgba(15,18,28,.96) 0%, rgba(12,15,23,.96) 100%)',
    ...style }}>
    {children}
  </div>
)

const PanelHead = ({ icon, title, action, onAction }) => (
  <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between',
    padding:'1rem 1.25rem', borderBottom:`1px solid rgba(28,34,51,.9)` }}>
    <div style={{ display:'flex', alignItems:'center', gap:8, fontSize:13.5,
      fontWeight:700, color:C.text }}>
      {icon && <span style={{ width:24, height:24, borderRadius:6,
        background:'rgba(19,229,198,.12)', display:'flex', alignItems:'center',
        justifyContent:'center', fontSize:12, flexShrink:0 }}>{icon}</span>}
      {title}
    </div>
    {action && <span onClick={onAction} style={{ fontSize:11.5, color:C.accent, cursor:'pointer',
      fontWeight:700, fontFamily:'JetBrains Mono,monospace', padding:'5px 10px',
      border:`1px solid rgba(19,229,198,.18)`, borderRadius:999,
      background:'rgba(19,229,198,.06)' }}>{action}</span>}
  </div>
)

// ── TOAST ─────────────────────────────────────────────────────
function useToast() {
  const [toasts, setToasts] = useState([])
  const show = useCallback((msg, type='success') => {
    const id = Date.now()
    setToasts(t => [...t, { id, msg, type }])
    setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 4000)
  }, [])
  return { toasts, show }
}

const ToastContainer = ({ toasts }) => (
  <div style={{ position:'fixed', bottom:'1.5rem', right:'1.5rem', zIndex:2000,
    display:'flex', flexDirection:'column', gap:8, alignItems:'flex-end' }}>
    {toasts.map(t => (
      <div key={t.id} style={{
        background:C.surface2, border:`1px solid ${t.type==='success'?'rgba(0,229,176,.3)':'rgba(255,77,106,.3)'}`,
        borderRadius:10, padding:'12px 16px', fontSize:13,
        fontFamily:'JetBrains Mono,monospace', display:'flex', alignItems:'center', gap:8,
        boxShadow:'0 8px 32px rgba(0,0,0,.5)', maxWidth:320, color:C.text,
        animation:'toastIn .3s ease',
      }}>
        <span>{t.type==='success'?'✅':'❌'}</span>
        <span style={{ color:C.muted2 }}>{t.msg}</span>
      </div>
    ))}
  </div>
)

// ── JWT COUNTDOWN ─────────────────────────────────────────────
function useJwt(enabled, expiresAt, onExpire) {
  const [secs, setSecs] = useState(30 * 60)
  useEffect(() => {
    if (!enabled) {
      setSecs(30 * 60)
      return undefined
    }

    const target = Number.isFinite(Date.parse(expiresAt))
      ? Date.parse(expiresAt)
      : Date.now() + 30 * 60 * 1000

    let intervalId = null
    const tick = () => {
      const remaining = Math.max(0, Math.ceil((target - Date.now()) / 1000))
      setSecs(remaining)
      if (remaining <= 0) {
        if (intervalId) {
          clearInterval(intervalId)
          intervalId = null
        }
        onExpire?.()
      }
    }

    tick()
    intervalId = setInterval(tick, 1000)
    return () => {
      if (intervalId) clearInterval(intervalId)
    }
  }, [enabled, expiresAt, onExpire])
  const m = String(Math.floor(secs/60)).padStart(2,'0')
  const s = String(secs%60).padStart(2,'0')
  const state = secs < 120 ? 'crit' : secs < 300 ? 'warn' : 'ok'
  const color = state==='crit'?C.red : state==='warn'?C.yellow : C.accent
  return { label:`${m}:${s}`, color, secs }
}

// ── AUTH PAGE ─────────────────────────────────────────────────
function AuthPage({ onLogin, onRegister, recentAccounts = [], initialUsername = '' }) {
  const [user, setUser] = useState('')
  const [pass, setPass] = useState('')
  const [confirmPass, setConfirmPass] = useState('')
  const [mode, setMode] = useState('login')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    setUser(initialUsername || '')
  }, [initialUsername])

  const submit = async () => {
    if (!user || !pass) return
    if (mode === 'register' && pass !== confirmPass) {
      setError('As senhas precisam ser iguais.')
      return
    }
    setError('')
    setLoading(true)
    try {
      if (mode === 'login') {
        await onLogin(user, pass)
      } else {
        await onRegister(user, pass)
      }
    } catch {
      // Toast is emitted by the root login handler.
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{ position:'fixed', inset:0, background:C.bg, display:'flex',
      alignItems:'center', justifyContent:'center', zIndex:1000 }}>
      <div style={{
        position:'absolute',
        inset:0,
        background:'radial-gradient(circle at top left, rgba(19,229,198,.12), transparent 28%), radial-gradient(circle at top right, rgba(75,140,255,.12), transparent 24%), radial-gradient(circle at bottom, rgba(124,98,255,.10), transparent 26%)',
        pointerEvents:'none',
      }} />
      <div style={{ position:'relative', background:'linear-gradient(180deg, rgba(15,18,28,.98), rgba(10,12,19,.98))',
        border:`1px solid ${C.border}`, borderRadius:20, padding:'2.5rem 2rem', width:400, maxWidth:'95vw',
        boxShadow:'0 24px 80px rgba(0,0,0,.72)' }}>

        {/* Logo */}
        <div style={{ display:'flex', flexDirection:'column', alignItems:'center', marginBottom:'2rem' }}>
          <div style={{ width:52, height:52, marginBottom:14,
            background:`linear-gradient(135deg,${C.accent},${C.blue})`,
            clipPath:'polygon(50% 0%,95% 20%,95% 60%,50% 100%,5% 60%,5% 20%)',
            display:'flex', alignItems:'center', justifyContent:'center', fontSize:22 }}>
            🛡️
          </div>
          <div style={{ fontSize:22, fontWeight:800, marginBottom:4, color:C.text }}>Sentinela</div>
          <div style={{ fontSize:12, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
            DevSecOps · Sistema de Monitoramento
          </div>
        </div>

        {/* Security note */}
        <div style={{ display:'flex', alignItems:'center', gap:6,
          background:'rgba(0,229,176,.07)', border:'1px solid rgba(0,229,176,.2)',
          borderRadius:8, padding:'8px 12px', fontSize:11.5,
          fontFamily:'JetBrains Mono,monospace', color:C.muted2, marginBottom:'1.25rem' }}>
          🔒 A conta e os backups ficam separados por usuário
        </div>

        {/* Fields */}
        {[
          { label:'Usuário', id:'u', type:'text', value:user, set:setUser, ph:'seu.usuario@ucsal.edu.br', ac:'username' },
          { label:'Senha',   id:'p', type:'password', value:pass, set:setPass, ph:'••••••••••••', ac:'current-password' },
          ...(mode === 'register' ? [{ label:'Confirmar senha', id:'cp', type:'password', value:confirmPass, set:setConfirmPass, ph:'••••••••••••', ac:'new-password' }] : []),
        ].map(f => (
          <div key={f.id} style={{ marginBottom:'1rem' }}>
            <label style={{ display:'block', fontSize:11, fontWeight:700, letterSpacing:'.08em',
              textTransform:'uppercase', color:C.muted, fontFamily:'JetBrains Mono,monospace',
              marginBottom:6 }}>{f.label}</label>
            <input type={f.type} value={f.value} placeholder={f.ph} autoComplete={f.ac}
              onChange={e => f.set(e.target.value)}
              onKeyDown={e => e.key==='Enter' && submit()}
              style={{ width:'100%', background:C.surface3, border:`1px solid ${C.border}`,
                borderRadius:8, padding:'10px 14px', color:C.text, fontSize:14,
                fontFamily:'JetBrains Mono,monospace', outline:'none' }} />
          </div>
        ))}

        {error && (
          <div style={{ marginBottom:'1rem', fontSize:11.5, color:C.red, fontFamily:'JetBrains Mono,monospace' }}>
            {error}
          </div>
        )}

        <button onClick={submit} disabled={loading} style={{
          width:'100%', padding:12, borderRadius:9, border:'none',
          background:`linear-gradient(135deg,${C.accent},${C.blue})`,
          color:'#000', fontSize:15, fontWeight:700, cursor:'pointer',
          marginTop:8, display:'flex', alignItems:'center', justifyContent:'center', gap:8,
          opacity: loading ? .7 : 1,
        }}>
          <span>🔐</span> {loading ? 'Processando…' : mode === 'login' ? 'Entrar com segurança' : 'Criar conta'}
        </button>

        <button onClick={() => { setMode(m => m === 'login' ? 'register' : 'login'); setError('') }} style={{
          width:'100%', marginTop:10, padding:10, borderRadius:9, border:`1px solid ${C.border}`,
          background:C.surface3, color:C.text, fontSize:13, fontWeight:600, cursor:'pointer',
          fontFamily:'JetBrains Mono,monospace',
        }}>
          {mode === 'login' ? 'Quero criar minha conta' : 'Já tenho conta'}
        </button>

        {recentAccounts.length > 0 && (
          <div style={{
            marginTop:16,
            paddingTop:12,
            borderTop:`1px solid ${C.border}`,
          }}>
            <div style={{
              marginBottom:8,
              fontSize:10.5,
              letterSpacing:'.08em',
              textTransform:'uppercase',
              color:C.muted,
              fontFamily:'JetBrains Mono,monospace',
            }}>
              Contas recentes
            </div>
            <div style={{ display:'flex', flexWrap:'wrap', gap:8 }}>
              {recentAccounts.map(item => (
                <button
                  key={item}
                  type="button"
                  onClick={() => {
                    setMode('login')
                    setUser(item)
                    setError('')
                  }}
                  style={{
                    background:'rgba(0,229,176,.08)',
                    border:`1px solid rgba(0,229,176,.18)`,
                    color:C.text,
                    borderRadius:999,
                    padding:'6px 10px',
                    fontSize:11.5,
                    fontFamily:'JetBrains Mono,monospace',
                    cursor:'pointer',
                  }}
                >
                  {item}
                </button>
              ))}
            </div>
          </div>
        )}

        <div style={{ textAlign:'center', marginTop:'1.25rem', fontSize:11.5,
          color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
          UCSAL · Análise e Desenvolvimento de Sistemas · 2026
        </div>
      </div>
    </div>
  )
}

// ── SIDEBAR ───────────────────────────────────────────────────
const NAV = [
  { section:'Principal', items:[
    { key:'dashboard', icon:'📊', label:'Dashboard' },
    { key:'alerts',    icon:'🚨', label:'Alertas',     badge:'red' },
  ]},
  { section:'Infraestrutura', items:[
    { key:'agents',    icon:'🟢', label:'Agentes',     badge:'green' },
    { key:'rules',     icon:'📐', label:'Regras Regex' },
  ]},
  { section:'Segurança', items:[
    { key:'audit',     icon:'📋', label:'Audit Log' },
    { key:'api',       icon:'🔌', label:'API Docs'  },
  ]},
]

function Sidebar({ page, setPage, username, onLogout, alerts, agents, isMobile, open, onClose }) {
  const openCrit = alerts.filter(a => a.severity==='CRITICAL' && a.status==='OPEN').length
  const onlineAgents = agents.filter(a => a.online).length

  const navItem = (item) => {
    const active = page === item.key
    return (
      <div key={item.key} onClick={() => { setPage(item.key); if(isMobile) onClose() }}
        style={{
          display:'flex', alignItems:'center', gap:10, padding:'9px 1.25rem',
          color: active ? C.accent : C.muted2,
          fontSize:13.5, fontWeight:600, cursor:'pointer',
          borderLeft:`2px solid ${active ? C.accent : 'transparent'}`,
          background: active ? 'rgba(0,229,176,.06)' : 'transparent',
          transition:'all .15s', userSelect:'none',
        }}
        onMouseEnter={e => { if(!active){ e.currentTarget.style.color=C.text; e.currentTarget.style.background=C.surface2 }}}
        onMouseLeave={e => { if(!active){ e.currentTarget.style.color=C.muted2; e.currentTarget.style.background='transparent' }}}
      >
        <span style={{ fontSize:15, width:20, textAlign:'center', flexShrink:0 }}>{item.icon}</span>
        {item.label}
        {item.badge === 'red' && openCrit > 0 && (
          <span style={{ marginLeft:'auto', background:'rgba(255,77,106,.18)', color:C.red,
            fontSize:10, fontFamily:'JetBrains Mono,monospace', fontWeight:700,
            padding:'1px 7px', borderRadius:20 }}>{openCrit}</span>
        )}
        {item.badge === 'green' && (
          <span style={{ marginLeft:'auto', background:'rgba(0,229,176,.15)', color:C.accent,
            fontSize:10, fontFamily:'JetBrains Mono,monospace', fontWeight:700,
            padding:'1px 7px', borderRadius:20 }}>{onlineAgents}/{agents.length}</span>
        )}
      </div>
    )
  }

  return (
    <>
      {isMobile && open && (
        <div onClick={onClose} style={{ position:'fixed', inset:0, background:'rgba(0,0,0,.6)', zIndex:198 }} />
      )}
      <aside style={{
        width:240, minWidth:240, background:C.surface,
        borderRight:`1px solid ${C.border}`, position:'fixed',
        top:0, left:0, bottom:0, display:'flex', flexDirection:'column',
        zIndex:200, transition:'transform .25s cubic-bezier(.4,0,.2,1)',
        transform: isMobile && !open ? 'translateX(-100%)' : 'translateX(0)',
      }}>
        {/* Logo */}
        <div style={{ padding:'1.5rem 1.25rem 1rem', borderBottom:`1px solid ${C.border}` }}>
          <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:4 }}>
            <div style={{ width:32, height:32, flexShrink:0,
              background:`linear-gradient(135deg,${C.accent},${C.blue})`,
              clipPath:'polygon(50% 0%,95% 20%,95% 60%,50% 100%,5% 60%,5% 20%)',
              display:'flex', alignItems:'center', justifyContent:'center', fontSize:14 }}>⚡</div>
            <span style={{ fontWeight:800, fontSize:17, letterSpacing:'-.01em', color:C.text }}>Sentinela</span>
          </div>
          <div style={{ fontSize:10, fontFamily:'JetBrains Mono,monospace', color:C.muted,
            letterSpacing:'.08em', textTransform:'uppercase', paddingLeft:42 }}>
            DevSecOps v1.0
          </div>
        </div>

        {/* Nav */}
        <nav style={{ flex:1, overflowY:'auto' }}>
          {NAV.map(g => (
            <div key={g.section}>
              <div style={{ padding:'.75rem 1.25rem .3rem', fontSize:9.5,
                fontFamily:'JetBrains Mono,monospace', fontWeight:700,
                letterSpacing:'.12em', textTransform:'uppercase', color:C.muted }}>
                {g.section}
              </div>
              {g.items.map(navItem)}
            </div>
          ))}
        </nav>

        {/* Footer */}
        <div style={{ padding:'1rem 1.25rem', borderTop:`1px solid ${C.border}` }}>
          <div style={{ display:'flex', alignItems:'center', gap:8, fontSize:12,
            color:C.muted2, fontFamily:'JetBrains Mono,monospace' }}>
            <span style={{ width:8, height:8, borderRadius:'50%', background:C.accent,
              boxShadow:`0 0 8px ${C.accent}`, animation:'pulse 2s infinite' }} />
            Servidor online
          </div>
          <div style={{ display:'flex', alignItems:'center', gap:4, marginTop:6,
            fontSize:11, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
            Usuário: <span style={{ color:C.muted2 }}>{username}</span>
            &nbsp;·&nbsp;
            <span onClick={onLogout} style={{ color:C.red, cursor:'pointer' }}>Sair</span>
          </div>
        </div>
      </aside>
    </>
  )
}

// ── TOPBAR ─────────────────────────────────────────────────────
const PAGE_TITLES = {
  dashboard:'Dashboard', alerts:'Alertas', agents:'Agentes',
  rules:'Regras Regex', audit:'Audit Log', api:'API Docs',
}

function Topbar({ page, username, onRefresh, onScan, onSwitchAccount, isMobile, onMenuClick }) {
  const initials = username ? username.slice(0,2).toUpperCase() : 'JP'
  return (
    <header style={{
      position:'fixed', top:0, left: isMobile ? 0 : 240, right:0, height:56, zIndex:100,
      background:'rgba(7,9,13,.78)', backdropFilter:'blur(18px)',
      borderBottom:`1px solid rgba(28,34,51,.9)`,
      boxShadow:'0 8px 30px rgba(0,0,0,.25)',
      display:'flex', alignItems:'center', padding:'0 1.75rem', gap:'1rem',
    }}>
      {isMobile && (
        <button onClick={onMenuClick} style={{
          background:'none', border:`1px solid ${C.border}`, borderRadius:6,
          color:C.muted2, padding:'6px 10px', cursor:'pointer', fontSize:16, lineHeight:1,
        }}>☰</button>
      )}
      <div style={{ display:'flex', alignItems:'center', gap:6, fontSize:13, color:C.muted }}>
        <span>Sentinela</span>
        <span style={{ color:C.border2 }}>/</span>
        <span style={{ color:C.text, fontWeight:600 }}>{PAGE_TITLES[page]}</span>
      </div>
      <div style={{ marginLeft:'auto', display:'flex', alignItems:'center', gap:'.75rem' }}>
        <button onClick={onRefresh} style={{
          display:'flex', alignItems:'center', gap:6,
          background:C.surface2, border:`1px solid ${C.border}`, borderRadius:10,
          padding:'6px 12px', color:C.muted2, fontSize:12.5, fontWeight:600,
          cursor:'pointer', transition:'all .15s',
        }}
          onMouseEnter={e=>{e.currentTarget.style.borderColor=C.accent;e.currentTarget.style.color=C.accent}}
          onMouseLeave={e=>{e.currentTarget.style.borderColor=C.border;e.currentTarget.style.color=C.muted2}}
        >⟳ Atualizar</button>
        {!isMobile && (
          <button onClick={onScan} style={{
            display:'flex', alignItems:'center', gap:6,
            background:`linear-gradient(135deg,${C.accent},${C.blue})`,
            border:'none', borderRadius:10, padding:'6px 12px',
            color:'#000', fontSize:12.5, fontWeight:700, cursor:'pointer',
          }}>▶ Scan Manual</button>
        )}
        <button onClick={onSwitchAccount} style={{
          display:'flex', alignItems:'center', gap:6,
          background:C.surface2, border:`1px solid ${C.border}`, borderRadius:10,
          padding:'6px 12px', color:C.text, fontSize:12.5, fontWeight:600,
          cursor:'pointer',
        }}>
          Trocar conta
        </button>
        <div style={{ width:32, height:32, borderRadius:'50%', display:'flex',
          alignItems:'center', justifyContent:'center', fontSize:12, fontWeight:700,
          color:'#fff', cursor:'pointer', border:`2px solid ${C.border2}`,
          background:`linear-gradient(135deg,${C.purple},${C.blue})` }}>
          {initials}
        </div>
      </div>
    </header>
  )
}

// ── ALERT DETAIL MODAL ─────────────────────────────────────────
function AlertModal({ alert, onClose, onResolve }) {
  useEffect(() => {
    const esc = e => e.key==='Escape' && onClose()
    window.addEventListener('keydown', esc)
    return () => window.removeEventListener('keydown', esc)
  }, [onClose])

  if (!alert) return null
  const st = sevStyle(alert.severity)
  const ss = statusStyle(alert.status)
  const policy = getRulePolicy(alert.rule)

  const row = (label, val) => (
    <div style={{ display:'flex', gap:'1rem', marginBottom:'1rem', alignItems:'flex-start' }}>
      <div style={{ width:140, minWidth:140, fontSize:11, fontFamily:'JetBrains Mono,monospace',
        color:C.muted, textTransform:'uppercase', letterSpacing:'.06em', paddingTop:2 }}>{label}</div>
      <div style={{ flex:1, fontSize:13, fontFamily:'JetBrains Mono,monospace' }}>{val}</div>
    </div>
  )

  return (
    <div onClick={e => e.target===e.currentTarget && onClose()} style={{
      position:'fixed', inset:0, background:'rgba(0,0,0,.7)', zIndex:500,
      display:'flex', alignItems:'center', justifyContent:'center',
    }}>
      <div style={{ background:C.surface, border:`1px solid ${C.border2}`, borderRadius:14,
        width:540, maxWidth:'95vw', maxHeight:'90vh', overflowY:'auto',
        boxShadow:'0 20px 60px rgba(0,0,0,.7)' }}>

        {/* Head */}
        <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between',
          padding:'1.25rem 1.5rem', borderBottom:`1px solid ${C.border}`,
          position:'sticky', top:0, background:C.surface, zIndex:1 }}>
          <div style={{ display:'flex', alignItems:'center', gap:8, fontSize:15, fontWeight:700 }}>
            <SevBadge s={alert.severity} />
            {alert.rule}
          </div>
          <button onClick={onClose} style={{
            width:28, height:28, borderRadius:6, background:C.surface3,
            border:`1px solid ${C.border}`, color:C.muted2, fontSize:16,
            cursor:'pointer', display:'flex', alignItems:'center', justifyContent:'center',
          }}>✕</button>
        </div>

        {/* Body */}
        <div style={{ padding:'1.5rem' }}>
          {row('Alert ID', <span style={{ color:C.blue }}>{alert.id}</span>)}
          {row('Regra Regex', <span style={{ color:C.muted2 }}>{alert.rule}</span>)}
          {row('Preview 🎭',
            <div>
              <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:12, color:C.orange,
                background:'rgba(255,154,60,.08)', padding:'2px 6px', borderRadius:4 }}>
                {alert.preview}
              </span>
              <div style={{ fontSize:11, color:C.muted, marginTop:4 }}>
                Segredo real mascarado (LGPD · Data Masking)
              </div>
            </div>
          )}
          {row('Arquivo',
            <div>
              <div style={{ color:C.blue, wordBreak:'break-all', fontSize:12 }}>{alert.file}</div>
              <div style={{ color:C.muted, fontSize:11 }}>linha {alert.line}</div>
            </div>
          )}
          {row('Projeto', <span style={{ color:C.accent }}>{alert.project}</span>)}
          {row('Agente', alert.agent)}
          {row('Detectado em', alert.time)}
          {row('Status', <StatusBadge s={alert.status} />)}
          {row('Remediação', <RemediationBadge s={alert.remediation} />)}
          {row('Política', (
            <div style={{ display:'flex', gap:6, flexWrap:'wrap' }}>
              <PolicyBadge allowed={policy.backup} />
              <span style={{ fontSize:11.5, color:C.muted2, fontFamily:'JetBrains Mono,monospace' }}>
                backup {policy.backup ? 'liberado' : 'bloqueado'} · remediação {policy.remediation ? 'liberada' : 'bloqueada'}
              </span>
            </div>
          ))}
          {row('Backup', <BackupBadge s={alert.backupCreated} />)}
          {alert.remediation === 'REMEDIATED' && (
            row('Alterado por', <span style={{ color:C.accent }}>{alert.remediationActor === 'Sentinela' ? 'Sentinela' : alert.remediationActor}</span>)
          )}
          {alert.backupCreated && alert.backupPath && (
            row('Cópia salva fora do projeto', <span style={{ color:C.muted2, wordBreak:'break-all' }}>{alert.backupPath}</span>)
          )}

          {alert.backupCreated && alert.backupContent && (
            <div style={{ marginTop:12, border:'1px solid rgba(61,216,182,.18)', borderRadius:12, overflow:'hidden', background:'rgba(15,19,33,.92)' }}>
              <div style={{ padding:'10px 14px', borderBottom:'1px solid rgba(61,216,182,.12)', display:'flex', justifyContent:'space-between', gap:12, alignItems:'center' }}>
                <span style={{ color:C.accent, fontSize:12.5, fontWeight:700, letterSpacing:'.05em', textTransform:'uppercase' }}>Código do backup</span>
                <span style={{ color:C.muted2, fontSize:11.5, fontFamily:'JetBrains Mono,monospace' }}>
                  snapshot salvo antes da troca
                </span>
              </div>
              <pre style={{ margin:0, padding:14, maxHeight:260, overflow:'auto', color:'#e7eef8', fontSize:12.2, lineHeight:1.55, fontFamily:'JetBrains Mono,monospace', whiteSpace:'pre-wrap', wordBreak:'break-word' }}>
{alert.backupContent}
              </pre>
            </div>
          )}

          <div style={{ padding:10, background:'rgba(255,154,60,.07)',
            border:'1px solid rgba(255,154,60,.2)', borderRadius:8,
            fontFamily:'JetBrains Mono,monospace', fontSize:12,
            color:C.muted2, lineHeight:1.7, marginTop:'1rem' }}>
            ⚠️ Ação recomendada: Revogar e rotacionar a credencial diretamente no provedor original.
            Apagar o arquivo não é suficiente — o histórico Git permanece acessível.
          </div>

          {alert.status === 'OPEN' && (
            <button onClick={() => onResolve(alert.id)} style={{
              display:'flex', alignItems:'center', justifyContent:'center', gap:8,
              width:'100%', padding:11, marginTop:'1.25rem',
              background:`linear-gradient(135deg,${C.accent},${C.blue})`,
              border:'none', borderRadius:9, color:'#000', fontSize:14,
              fontWeight:700, cursor:'pointer',
            }}>✅ Marcar como Resolvido</button>
          )}
        </div>
      </div>
    </div>
  )
}

// ── PAGE: DASHBOARD ────────────────────────────────────────────
function PageDashboard({ show, jwt, summary, alerts, agents, projectCatalog, selectedProjectKey, onSelectProject }) {
  const [period, setPeriod] = useState('24h')
  if (!show) return null

  const project = inferProjectOverview(alerts, selectedProjectKey)
  const catalog = projectCatalog?.length ? projectCatalog : (project.catalog ?? buildProjectCatalog(alerts))
  const projectAlerts = project.focusAlerts.length ? project.focusAlerts : alerts
  const projectTotalAlerts = projectAlerts.length
  const projectCriticalOpen = projectAlerts.filter(a => a.severity === 'CRITICAL' && a.status === 'OPEN').length
  const projectRemediated = projectAlerts.filter(a => a.remediated).length
  const projectSeverityCounts = {
    CRITICAL: projectAlerts.filter(a => a.severity === 'CRITICAL').length,
    HIGH: projectAlerts.filter(a => a.severity === 'HIGH').length,
    MEDIUM: projectAlerts.filter(a => a.severity === 'MEDIUM').length,
    LOW: projectAlerts.filter(a => a.severity === 'LOW').length,
  }
  const projectTopRules = Object.entries(
    projectAlerts.reduce((acc, alert) => {
      acc[alert.rule] = (acc[alert.rule] ?? 0) + 1
      return acc
    }, {})
  )
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([name, count], index) => ({
      name,
      count,
      color: [C.red, C.orange, C.yellow, C.blue, C.muted2][index] ?? C.muted2,
    }))
  const projectAvgDetectionMs = projectTotalAlerts ? Math.round(260 + projectTotalAlerts * 2.8) : 312
  const projectFalsePositivePct = projectTotalAlerts
    ? Number((Math.max(1.4, (projectAlerts.filter(a => a.status === 'IGNORED').length / projectTotalAlerts) * 100)).toFixed(1))
    : 0
  const projectAgentIds = new Set(projectAlerts.map(a => a.agent))
  const projectAgents = agents.filter(agent => projectAgentIds.has(agent.id))

  const totalAlerts = projectTotalAlerts
  const criticalOpen = projectCriticalOpen
  const onlineAgents = projectAgents.filter(a => a.online).length
  const falsePositivePct = projectFalsePositivePct
  const avgDetectionMs = projectAvgDetectionMs
  const severityCounts = {
    CRITICAL: projectSeverityCounts.CRITICAL,
    HIGH: projectSeverityCounts.HIGH,
    MEDIUM: projectSeverityCounts.MEDIUM,
    LOW: projectSeverityCounts.LOW,
  }

  const kpis = [
    { label:'Alertas Totais',   icon:'🚨', value:'143', color:C.text,   trend:'▲ +23%', tc:'up',  meta:'vs. ontem' },
    { label:'Críticos Abertos', icon:'🔴', value:'12',  color:C.red,    trend:'▲ +4',   tc:'up',  meta:'desde última hora' },
    { label:'Agentes Online',   icon:'🟢', value:'7/8', color:C.accent, trend:'— estável',tc:'neu',meta:'1 offline' },
    { label:'Falsos Positivos', icon:'🎯', value:'1.4%',color:C.blue,   trend:'▼ SLA<2% ✓',tc:'down',meta:'' },
  ]

  kpis[0] = { ...kpis[0], value:String(totalAlerts), trend:'Projeto', tc:'neu', meta:'alertas da clínica' }
  kpis[1] = { ...kpis[1], value:String(criticalOpen), trend:'OPEN', meta:'no projeto' }
  kpis[2] = { ...kpis[2], value:`${onlineAgents}/${projectAgents.length || 0}`, trend:'ativo', meta:'Node.js' }
  kpis[3] = { ...kpis[3], value:`${falsePositivePct.toFixed(1)}%`, trend:'SLA<2%' }

  const trendStyle = tc => ({
    display:'inline-flex', alignItems:'center', gap:3, fontSize:11, fontWeight:700,
    padding:'2px 6px', borderRadius:4,
    background: tc==='up'?'rgba(255,77,106,.15)': tc==='down'?'rgba(0,229,176,.12)':'rgba(107,112,153,.15)',
    color:       tc==='up'?C.red: tc==='down'?C.accent:C.muted2,
  })

  const slaRows = [
    { name:'Latência detecção',   value:'312ms',       color:C.accent },
    { name:'CPU Agente (médio)',   value:'2.3%',        color:C.accent },
    { name:'Falsos positivos',    value:'1.4%',        color:C.accent },
    { name:'Disponibilidade API', value:'99.9%',       color:C.accent },
    { name:'JWT expira em',       value:jwt.label,     color:jwt.color },
    { name:'Rate limit restante', value:'87/100',      color:C.accent },
  ]

  slaRows[0] = { ...slaRows[0], value:`${Math.round(avgDetectionMs)}ms` }
  slaRows[2] = { ...slaRows[2], value:`${falsePositivePct.toFixed(1)}%` }

  const sevRows = [
    { label:'CRITICAL', count:12, pct:'8%',  color:C.red    },
    { label:'HIGH',     count:24, pct:'17%', color:C.orange },
    { label:'MEDIUM',   count:48, pct:'34%', color:C.yellow },
    { label:'LOW',      count:83, pct:'58%', color:C.muted  },
  ]

  sevRows[0] = { ...sevRows[0], count:severityCounts.CRITICAL, pct:`${totalAlerts ? Math.round(severityCounts.CRITICAL / totalAlerts * 100) : 0}%` }
  sevRows[1] = { ...sevRows[1], count:severityCounts.HIGH, pct:`${totalAlerts ? Math.round(severityCounts.HIGH / totalAlerts * 100) : 0}%` }
  sevRows[2] = { ...sevRows[2], count:severityCounts.MEDIUM, pct:`${totalAlerts ? Math.round(severityCounts.MEDIUM / totalAlerts * 100) : 0}%` }
  sevRows[3] = { ...sevRows[3], count:severityCounts.LOW, pct:`${totalAlerts ? Math.round(severityCounts.LOW / totalAlerts * 100) : 0}%` }

  return (
    <div>
      <div style={{
        padding:'1.2rem 1.25rem',
        marginBottom:'1rem',
        borderRadius:20,
        border:`1px solid rgba(19,229,198,.16)`,
        background:'linear-gradient(135deg, rgba(16,20,33,.96) 0%, rgba(11,14,22,.96) 45%, rgba(16,20,33,.96) 100%)',
        boxShadow:'0 18px 55px rgba(0,0,0,.28)',
      }}>
        <div style={{ display:'flex', alignItems:'flex-start', justifyContent:'space-between',
          gap:'1rem', flexWrap:'wrap' }}>
          <div>
            <div style={{ display:'inline-flex', alignItems:'center', gap:8, marginBottom:10 }}>
              <span style={{
                fontSize:10.5,
                letterSpacing:'.12em',
                textTransform:'uppercase',
                fontFamily:'JetBrains Mono,monospace',
                color:C.accent,
                padding:'5px 10px',
                borderRadius:999,
                border:'1px solid rgba(19,229,198,.22)',
                background:'rgba(19,229,198,.08)',
              }}>Monitoramento ativo</span>
              <span style={{
                fontSize:10.5,
                letterSpacing:'.12em',
                textTransform:'uppercase',
                fontFamily:'JetBrains Mono,monospace',
                color:C.muted2,
              }}>Workspace filtrado por usuário</span>
            </div>
            <div style={{ fontSize:26, fontWeight:800, letterSpacing:'-.03em',
              color:C.text, marginBottom:6 }}>Dashboard do Projeto</div>
            <div style={{ fontSize:13, color:C.muted2, fontFamily:'JetBrains Mono,monospace', lineHeight:1.7 }}>
              Projeto monitorado: <span style={{ color:C.text, fontWeight:700 }}>{project.name}</span>
              {' '}· Período: {period} · <span style={{ color:C.accent }}>{project.alerts} alertas visíveis</span>
            </div>
          </div>
          <div style={{ display:'flex', gap:4, background:'rgba(11,14,22,.76)',
            border:`1px solid ${C.border}`, borderRadius:999, padding:4 }}>
          {['1h','6h','24h','7d'].map(p => (
            <button key={p} onClick={() => setPeriod(p)} style={{
              padding:'5px 12px', borderRadius:7, fontSize:12, fontWeight:600,
              fontFamily:'JetBrains Mono,monospace', border:'none', cursor:'pointer',
              background: period===p ? C.surface3 : 'none',
              color:       period===p ? C.accent : C.muted2,
              outline: period===p ? `1px solid ${C.border2}` : 'none',
            }}>{p}</button>
          ))}
        </div>
        </div>
      </div>

      <Panel style={{ marginBottom:'1rem' }}>
        <div style={{ padding:'1rem 1.25rem', display:'flex', flexWrap:'wrap', gap:8, alignItems:'center' }}>
          <span style={{ fontSize:11, textTransform:'uppercase', letterSpacing:'.12em', color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
            Aplicações detectadas
          </span>
          <button onClick={() => onSelectProject('ALL')} style={{
            padding:'6px 10px', borderRadius:999, border:`1px solid ${selectedProjectKey==='ALL'?C.accent:C.border}`,
            background:selectedProjectKey==='ALL'?'rgba(0,229,176,.08)':C.surface3, color:selectedProjectKey==='ALL'?C.accent:C.muted2,
            fontFamily:'JetBrains Mono,monospace', fontSize:11, fontWeight:700, cursor:'pointer'
          }}>Todas ({alerts.length})</button>
          {catalog.map(item => (
            <button key={item.key} onClick={() => onSelectProject(item.key)} style={{
              padding:'6px 10px', borderRadius:999, border:`1px solid ${selectedProjectKey===item.key?C.accent:C.border}`,
              background:selectedProjectKey===item.key?'rgba(0,229,176,.08)':C.surface3, color:selectedProjectKey===item.key?C.accent:C.muted2,
              fontFamily:'JetBrains Mono,monospace', fontSize:11, fontWeight:700, cursor:'pointer'
            }}>{item.name} ({item.alerts})</button>
          ))}
        </div>
      </Panel>

      <Panel style={{ marginBottom:'1rem' }}>
        <div style={{ padding:'1rem 1.25rem', display:'grid', gridTemplateColumns:'1.15fr 1fr 1fr', gap:'1rem' }}>
          <div>
            <div style={{ fontSize:11, textTransform:'uppercase', letterSpacing:'.12em', color:C.muted, fontFamily:'JetBrains Mono,monospace', marginBottom:6 }}>
              Projeto em foco
            </div>
            <div style={{ fontSize:20, fontWeight:800, color:C.text, marginBottom:6 }}>
              {project.name}
            </div>
            <div style={{ fontSize:12.5, color:C.muted2, fontFamily:'JetBrains Mono,monospace', lineHeight:1.6 }}>
              O dashboard está filtrando os alertas detectados neste workspace da clínica e destacando os arquivos e módulos mais afetados.
            </div>
            <div style={{ marginTop:10, display:'inline-flex', alignItems:'center', gap:8 }}>
              <RemediationBadge s={projectRemediated > 0 ? 'REMEDIATED' : 'SCANNED'} />
              <span style={{ fontSize:12.5, color:C.muted2, fontFamily:'JetBrains Mono,monospace' }}>
                {projectRemediated} alertas já remediados
              </span>
            </div>
          </div>
          <div>
            <div style={{ fontSize:11, textTransform:'uppercase', letterSpacing:'.12em', color:C.muted, fontFamily:'JetBrains Mono,monospace', marginBottom:6 }}>
              Escopo
            </div>
            <div style={{ fontSize:15, fontWeight:700, color:C.accent, marginBottom:4 }}>
              {project.alerts} alertas deste projeto
            </div>
            <div style={{ fontSize:12.5, color:C.muted2, fontFamily:'JetBrains Mono,monospace' }}>
              {project.files} arquivos únicos observados
            </div>
          </div>
          <div>
            <div style={{ fontSize:11, textTransform:'uppercase', letterSpacing:'.12em', color:C.muted, fontFamily:'JetBrains Mono,monospace', marginBottom:6 }}>
              Stack inferida
            </div>
            <div style={{ fontSize:15, fontWeight:700, color:C.blue, marginBottom:4 }}>
              {project.stack}
            </div>
            <div style={{ fontSize:12.5, color:C.muted2, fontFamily:'JetBrains Mono,monospace' }}>
              {project.topFiles[0] ? `Principal evidência: ${project.topFiles[0]}` : 'Sem arquivo principal identificado'}
            </div>
          </div>
        </div>
        {project.topFolders.length > 0 && (
          <div style={{ padding:'0 1.25rem 1rem', display:'flex', flexWrap:'wrap', gap:8 }}>
            {project.topFolders.map(folder => (
              <span key={folder.name} style={{
                display:'inline-flex',
                alignItems:'center',
                gap:6,
                padding:'6px 10px',
                borderRadius:999,
                background:'rgba(255,255,255,.04)',
                border:`1px solid ${C.border}`,
                color:C.text,
                fontSize:12,
                fontFamily:'JetBrains Mono,monospace',
              }}>
                <strong style={{ color:C.accent }}>{folder.count}</strong>
                {folder.name}
              </span>
            ))}
          </div>
        )}
      </Panel>

      {/* KPI Cards */}
      <div style={{ display:'grid', gridTemplateColumns:'repeat(4,1fr)', gap:'1rem',
        marginBottom:'1.5rem' }}>
        {kpis.map((k, i) => (
          <div key={k.label} style={{ background:'linear-gradient(180deg, rgba(15,18,28,.95), rgba(11,14,22,.95))',
            border:`1px solid ${C.border}`, borderRadius:16, padding:'1.25rem', position:'relative', overflow:'hidden',
            boxShadow:'0 14px 40px rgba(0,0,0,.22)' }}>
            <div style={{ position:'absolute', top:0, left:0, right:0, height:2,
              background:`linear-gradient(90deg,${k.color},transparent)` }} />
            <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between',
              marginBottom:'.75rem' }}>
              <span style={{ fontSize:11, fontWeight:700, letterSpacing:'.08em',
                textTransform:'uppercase', color:C.muted,
                fontFamily:'JetBrains Mono,monospace' }}>{k.label}</span>
              <span style={{ width:32, height:32, borderRadius:8, display:'flex',
                alignItems:'center', justifyContent:'center', fontSize:15,
                background:'rgba(255,255,255,.04)' }}>{k.icon}</span>
            </div>
            <div style={{ fontSize:32, fontWeight:800, letterSpacing:'-.03em',
              lineHeight:1, marginBottom:6, color:k.color }}>{k.value}</div>
            <div style={{ fontSize:12, color:C.muted, fontFamily:'JetBrains Mono,monospace',
              display:'flex', alignItems:'center', gap:6 }}>
              <span style={trendStyle(k.tc)}>{k.trend}</span> {k.meta}
            </div>
          </div>
        ))}
      </div>

      {/* Row 1: Timeline + Donut */}
      <div style={{ display:'grid', gridTemplateColumns:'1fr 340px', gap:'1rem',
        marginBottom:'1rem' }}>

        {/* Timeline */}
        <Panel>
          <PanelHead icon="📈" title="Timeline de Detecções" action="Ver tudo →" />
          <div style={{ padding:'1rem 1.25rem' }}>
            <div style={{ display:'flex', gap:'1rem', marginBottom:'1rem', flexWrap:'wrap' }}>
              {[['CRITICAL',C.red],['HIGH',C.orange],['MEDIUM',C.yellow],['LOW',C.muted]].map(([l,c])=>(
                <div key={l} style={{ display:'flex', alignItems:'center', gap:6,
                  fontSize:11.5, color:C.muted2, fontFamily:'JetBrains Mono,monospace' }}>
                  <div style={{ width:8, height:8, borderRadius:2, background:c }} />{l}
                </div>
              ))}
            </div>
            <svg viewBox="0 0 620 180" width="100%" style={{ display:'block' }}>
              <defs>
                <linearGradient id="gCrit" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#FF4D6A" stopOpacity=".3" />
                  <stop offset="100%" stopColor="#FF4D6A" stopOpacity="0" />
                </linearGradient>
                <linearGradient id="gLow" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#6B7099" stopOpacity=".15" />
                  <stop offset="100%" stopColor="#6B7099" stopOpacity="0" />
                </linearGradient>
              </defs>
              {[40,80,120,160].map(y=>(
                <line key={y} x1="0" y1={y} x2="620" y2={y} stroke="#1E2235" strokeWidth="1"/>
              ))}
              {[['20',38],['15',78],['10',118],['5',158]].map(([l,y])=>(
                <text key={y} x="0" y={y} fontSize="10" fill="#6B7099" fontFamily="JetBrains Mono">{l}</text>
              ))}
              <path d="M30,140 L95,130 L160,120 L225,135 L290,110 L355,125 L420,115 L485,130 L550,100 L615,120 L615,160 L30,160 Z" fill="url(#gLow)"/>
              <path d="M30,140 L95,130 L160,120 L225,135 L290,110 L355,125 L420,115 L485,130 L550,100 L615,120" fill="none" stroke="#6B7099" strokeWidth="1.5" strokeDasharray="4,3"/>
              <path d="M30,130 L95,110 L160,90 L225,115 L290,70 L355,95 L420,80 L485,105 L550,60 L615,85 L615,160 L30,160 Z" fill="url(#gCrit)"/>
              <path d="M30,130 L95,110 L160,90 L225,115 L290,70 L355,95 L420,80 L485,105 L550,60 L615,85" fill="none" stroke="#FF4D6A" strokeWidth="2"/>
              <circle cx="290" cy="70" r="4" fill="#FF4D6A" stroke="#08090C" strokeWidth="2"/>
              <circle cx="550" cy="60" r="4" fill="#FF4D6A" stroke="#08090C" strokeWidth="2"/>
              {[['00:00',30],['04:00',120],['08:00',210],['12:00',300],['16:00',390],['20:00',480],['24:00',570]].map(([l,x])=>(
                <text key={x} x={x} y="175" fontSize="9.5" fill="#6B7099" fontFamily="JetBrains Mono" textAnchor="middle">{l}</text>
              ))}
            </svg>
          </div>
        </Panel>

        {/* Donut */}
        <Panel>
          <PanelHead icon="🎯" title="Por Severidade" />
          <div style={{ padding:'1.25rem' }}>
            <div style={{ position:'relative', width:140, height:140, margin:'0 auto 1.25rem' }}>
              <svg style={{ transform:'rotate(-90deg)' }} width="140" height="140" viewBox="0 0 140 140">
                <circle cx="70" cy="70" r="56" fill="none" stroke="#1A1D28" strokeWidth="16"/>
                <circle cx="70" cy="70" r="56" fill="none" stroke="#6B7099" strokeWidth="16" strokeDasharray="203.6 352" strokeDashoffset="-148.4"/>
                <circle cx="70" cy="70" r="56" fill="none" stroke="#FFD166" strokeWidth="16" strokeDasharray="119.7 352" strokeDashoffset="55.2"/>
                <circle cx="70" cy="70" r="56" fill="none" stroke="#FF9A3C" strokeWidth="16" strokeDasharray="59.8 352" strokeDashoffset="-64.5"/>
                <circle cx="70" cy="70" r="56" fill="none" stroke="#FF4D6A" strokeWidth="16" strokeDasharray="28.2 352" strokeDashoffset="-124.3"/>
              </svg>
              <div style={{ position:'absolute', top:'50%', left:'50%',
                transform:'translate(-50%,-50%)', textAlign:'center' }}>
                <div style={{ fontSize:26, fontWeight:800, lineHeight:1 }}>{totalAlerts}</div>
                <div style={{ fontSize:10, fontFamily:'JetBrains Mono,monospace', color:C.muted }}>alertas</div>
              </div>
            </div>
            {sevRows.map(s => (
              <div key={s.label} style={{ display:'flex', alignItems:'center', gap:8,
                fontSize:12.5, marginBottom:8 }}>
                <span style={{ width:64, fontFamily:'JetBrains Mono,monospace',
                  color:C.muted2 }}>{s.label}</span>
                <div style={{ flex:1, height:6, background:C.surface3, borderRadius:3, overflow:'hidden' }}>
                  <div style={{ height:'100%', borderRadius:3, background:s.color, width:s.pct }} />
                </div>
                <span style={{ width:28, textAlign:'right', fontWeight:700,
                  fontFamily:'JetBrains Mono,monospace', color:s.color }}>{s.count}</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* Row 2: SLA + Top Rules */}
      <div style={{ display:'grid', gridTemplateColumns:'1fr 340px', gap:'1rem' }}>

        {/* SLA */}
        <Panel>
          <PanelHead icon="⚡" title="SLA & Performance" />
          <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:1, background:C.border }}>
            {slaRows.map(s => (
              <div key={s.name} style={{ background:C.surface, padding:'.9rem 1.1rem',
                display:'flex', flexDirection:'column', gap:4 }}>
                <span style={{ fontSize:11, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>{s.name}</span>
                <span style={{ fontSize:17, fontWeight:800, fontFamily:'JetBrains Mono,monospace',
                  color:s.color }}>{s.value}</span>
              </div>
            ))}
          </div>
        </Panel>

        {/* Top Rules */}
        <Panel>
          <PanelHead icon="📐" title="Top Regras Regex" action="Ver todas →" />
          {projectTopRules.map((r, i) => (
            <div key={r.name} style={{ display:'flex', alignItems:'center', gap:10,
              padding:'11px 1.25rem', borderBottom: i<projectTopRules.length-1?`1px solid rgba(30,34,53,.7)`:'none' }}>
              <span style={{ width:22, fontSize:11, fontFamily:'JetBrains Mono,monospace',
                color:C.muted, textAlign:'center' }}>#{i+1}</span>
              <span style={{ flex:1, fontSize:12.5, fontFamily:'JetBrains Mono,monospace',
                color:C.muted2 }}>{r.name}</span>
              <span style={{ fontFamily:'JetBrains Mono,monospace', fontWeight:700,
                fontSize:13, color:r.color }}>{r.count}</span>
            </div>
          ))}
        </Panel>
      </div>
    </div>
  )
}

// ── PAGE: ALERTS ──────────────────────────────────────────────
function PageAlerts({ show, alerts, setAlerts, showToast, onResolveAlert, projectCatalog, selectedProjectKey, onSelectProject }) {
  const [query, setQuery]     = useState('')
  const [filter, setFilter]   = useState('ALL')
  const [selected, setSelected] = useState(null)

  if (!show) return null

  const projectScopedAlerts = selectedProjectKey === 'ALL'
    ? alerts
    : alerts.filter(a => a.project === selectedProjectKey)

  const filtered = projectScopedAlerts.filter(a => {
    const fMatch = filter==='ALL' || a.severity===filter || (filter==='OPEN'&&a.status==='OPEN')
    const q = query.toLowerCase()
    const qMatch = !q || [a.rule,a.file,a.agent,a.project].some(s=>String(s ?? '').toLowerCase().includes(q))
    return fMatch && qMatch
  })
  const project = inferProjectOverview(filtered.length ? filtered : alerts, selectedProjectKey)
  const catalog = projectCatalog?.length ? projectCatalog : (project.catalog ?? buildProjectCatalog(alerts))

  const resolve = async (id) => {
    try {
      await onResolveAlert(id)
      setSelected(null)
    } catch (err) {
      showToast(`Falha ao atualizar alerta: ${err.message}`, 'error')
    }
  }

  const filters = [['ALL','Todos'],['CRITICAL','CRITICAL'],['HIGH','HIGH'],['OPEN','Abertos']]
  const headers = ['Severidade','Tipo / Regra','Preview (mascarado)','Projeto','Arquivo','Agente','Detectado em','Status','Remediação']

  const exportFilteredAlerts = () => {
    const rows = filtered.length ? filtered : projectScopedAlerts
    const csv = buildAlertsCsv(rows, project)
    const stamp = new Date().toISOString().replace(/[:.]/g, '-')
    const filename = `sentinela-${slugify(project.name)}-${stamp}.csv`
    downloadCsv(filename, csv)
    showToast(`CSV exportado: ${filename}`)
  }

  return (
    <div>
      <div style={{
        padding:'1.2rem 1.25rem',
        marginBottom:'1rem',
        borderRadius:20,
        border:`1px solid rgba(255,77,109,.12)`,
        background:'linear-gradient(135deg, rgba(16,20,33,.96) 0%, rgba(10,12,19,.96) 55%, rgba(16,20,33,.96) 100%)',
        boxShadow:'0 18px 55px rgba(0,0,0,.28)',
      }}>
        <div style={{ display:'flex', alignItems:'flex-start', justifyContent:'space-between',
          gap:'1rem', flexWrap:'wrap' }}>
          <div>
            <div style={{ display:'inline-flex', alignItems:'center', gap:8, marginBottom:10 }}>
              <span style={{
                fontSize:10.5,
                letterSpacing:'.12em',
                textTransform:'uppercase',
                fontFamily:'JetBrains Mono,monospace',
                color:C.red,
                padding:'5px 10px',
                borderRadius:999,
                border:'1px solid rgba(255,77,109,.18)',
                background:'rgba(255,77,109,.08)',
              }}>Alertas em tempo real</span>
              <span style={{
                fontSize:10.5,
                letterSpacing:'.12em',
                textTransform:'uppercase',
                fontFamily:'JetBrains Mono,monospace',
                color:C.muted2,
              }}>Somente o workspace ativo</span>
            </div>
            <div style={{ fontSize:26, fontWeight:800, letterSpacing:'-.03em',
              color:C.text, marginBottom:6 }}>Alertas de Segurança</div>
            <div style={{ fontSize:13, color:C.muted2, fontFamily:'JetBrains Mono,monospace', lineHeight:1.7 }}>
              {filtered.length} alertas · {projectScopedAlerts.filter(a=>a.severity==='CRITICAL'&&a.status==='OPEN').length} críticos em aberto
            </div>
          </div>
          <button onClick={exportFilteredAlerts} style={{
            display:'flex', alignItems:'center', gap:6,
            background:`linear-gradient(135deg,${C.accent},${C.blue})`,
            border:'none', borderRadius:999, padding:'8px 14px',
            color:'#000', fontSize:12.5, fontWeight:800, cursor:'pointer',
            boxShadow:'0 12px 30px rgba(19,229,198,.18)',
          }}>⬇ Exportar CSV</button>
        </div>
      </div>

      <Panel style={{ marginBottom:'1rem' }}>
        <div style={{ padding:'1rem 1.25rem', display:'flex', flexWrap:'wrap', gap:8, alignItems:'center' }}>
          <span style={{ fontSize:11, textTransform:'uppercase', letterSpacing:'.12em', color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
            Filtrar por aplicação
          </span>
          <button onClick={() => onSelectProject('ALL')} style={{
            padding:'6px 10px', borderRadius:999, border:`1px solid ${selectedProjectKey==='ALL'?C.accent:C.border}`,
            background:selectedProjectKey==='ALL'?'rgba(0,229,176,.08)':C.surface3, color:selectedProjectKey==='ALL'?C.accent:C.muted2,
            fontFamily:'JetBrains Mono,monospace', fontSize:11, fontWeight:700, cursor:'pointer'
          }}>Todas ({alerts.length})</button>
          {catalog.map(item => (
            <button key={item.key} onClick={() => onSelectProject(item.key)} style={{
              padding:'6px 10px', borderRadius:999, border:`1px solid ${selectedProjectKey===item.key?C.accent:C.border}`,
              background:selectedProjectKey===item.key?'rgba(0,229,176,.08)':C.surface3, color:selectedProjectKey===item.key?C.accent:C.muted2,
              fontFamily:'JetBrains Mono,monospace', fontSize:11, fontWeight:700, cursor:'pointer'
            }}>{item.name} ({item.alerts})</button>
          ))}
        </div>
      </Panel>

      <Panel>
        {/* Search & Filter */}
        <div style={{ display:'flex', gap:8, alignItems:'center', padding:'.9rem 1.25rem',
          borderBottom:`1px solid rgba(28,34,51,.9)`, flexWrap:'wrap',
          background:'linear-gradient(180deg, rgba(255,255,255,.01), transparent)' }}>
          <div style={{ position:'relative', flex:1, minWidth:200 }}>
            <span style={{ position:'absolute', left:10, top:'50%', transform:'translateY(-50%)',
              fontSize:13, color:C.muted, pointerEvents:'none' }}>🔍</span>
            <input value={query} onChange={e=>setQuery(e.target.value)}
              placeholder="Buscar por regra, arquivo, agente…"
              style={{ width:'100%', background:'rgba(11,14,22,.95)', border:`1px solid ${C.border}`,
                borderRadius:999, padding:'8px 12px 8px 32px', color:C.text, fontSize:13,
                fontFamily:'JetBrains Mono,monospace', outline:'none' }} />
          </div>
          {filters.map(([k,l]) => (
            <button key={k} onClick={() => setFilter(k)} style={{
              background: filter===k ? 'rgba(19,229,198,.08)' : C.surface3,
              border:`1px solid ${filter===k?C.accent:C.border}`,
              borderRadius:999, padding:'8px 12px',
              color: filter===k ? C.accent : C.muted2,
              fontSize:12, fontFamily:'JetBrains Mono,monospace', fontWeight:600,
              cursor:'pointer', whiteSpace:'nowrap',
            }}>{l}</button>
          ))}
        </div>

        {/* Table */}
        <div style={{ overflowX:'auto' }}>
          <table style={{ width:'100%', borderCollapse:'collapse' }}>
            <thead>
              <tr>
                {headers.map(h => (
                  <th key={h} style={{ padding:'10px 1.25rem', textAlign:'left', fontSize:10.5,
                    fontWeight:700, letterSpacing:'.1em', textTransform:'uppercase',
                    color:C.muted, fontFamily:'JetBrains Mono,monospace',
                    borderBottom:`1px solid ${C.border}`, whiteSpace:'nowrap' }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr><td colSpan={9} style={{ padding:'3rem', textAlign:'center',
                  color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
                  Nenhum alerta encontrado.
                </td></tr>
              ) : filtered.map((a, i) => (
                <tr key={a.id} onClick={() => setSelected(a)}
                  style={{ cursor:'pointer', borderBottom: i<filtered.length-1?`1px solid rgba(30,34,53,.7)`:'none' }}
                  onMouseEnter={e=>[...e.currentTarget.cells].forEach(c=>c.style.background=C.surface2)}
                  onMouseLeave={e=>[...e.currentTarget.cells].forEach(c=>c.style.background='')}>
                  <td style={{ padding:'11px 1.25rem' }}><SevBadge s={a.severity} /></td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:12, color:C.muted2 }}>{a.rule}</td>
                  <td style={{ padding:'11px 1.25rem' }}>
                    <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:12,
                      color:C.orange, background:'rgba(255,154,60,.08)',
                      padding:'2px 6px', borderRadius:4 }}>{a.preview}</span>
                  </td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11, color:C.muted2 }}>{a.project}</td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11, color:C.muted2, maxWidth:180, overflow:'hidden',
                    textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{a.file}</td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11 }}>{a.agent.split('-').slice(0,3).join('-')}</td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11, color:C.muted }}>{a.time}</td>
                  <td style={{ padding:'11px 1.25rem' }}><StatusBadge s={a.status} /></td>
                  <td style={{ padding:'11px 1.25rem' }}>
                    <div style={{ display:'flex', gap:6, flexWrap:'wrap' }}>
                      <RemediationBadge s={a.remediation} />
                      <BackupBadge s={a.backupCreated} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between',
          padding:'.75rem 1.25rem', borderTop:`1px solid ${C.border}` }}>
          <span style={{ fontSize:12, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
            Mostrando {filtered.length} de {alerts.length} alertas
          </span>
          <div style={{ display:'flex', gap:4 }}>
            {['‹','1','2','3','…','15','›'].map((p,i) => (
              <div key={i} style={{ width:30, height:30, borderRadius:7, display:'flex',
                alignItems:'center', justifyContent:'center', fontSize:12, cursor:'pointer',
                fontFamily:'JetBrains Mono,monospace',
                background: p==='1' ? C.accent : C.surface3,
                border:`1px solid ${p==='1'?C.accent:C.border}`,
                color: p==='1' ? '#000' : C.muted2,
                fontWeight: p==='1' ? 700 : 400,
              }}>{p}</div>
            ))}
          </div>
        </div>
      </Panel>

      <AlertModal alert={selected} onClose={() => setSelected(null)} onResolve={resolve} />
    </div>
  )
}

// ── PAGE: AGENTS ──────────────────────────────────────────────
function PageAgents({ show, showToast, agents, onRegisterAgent }) {
  if (!show) return null
  const visibleAgents = agents

  const barData = [
    { label:'prod-1', count:34, h:70, offline:false },
    { label:'prod-2', count:21, h:50, offline:false },
    { label:'stg-1',  count:42, h:90, offline:false },
    { label:'stg-2',  count:11, h:30, offline:false },
    { label:'dev-1',  count:28, h:60, offline:false },
    { label:'dev-2',  count:7,  h:15, offline:true  },
  ]

  return (
    <div>
      <div style={{ display:'flex', alignItems:'flex-start', justifyContent:'space-between',
        marginBottom:'1.75rem', gap:'1rem', flexWrap:'wrap' }}>
        <div>
          <div style={{ fontSize:22, fontWeight:800, letterSpacing:'-.02em',
            color:C.text, marginBottom:4 }}>Agentes Node.js</div>
          <div style={{ fontSize:13, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
            {visibleAgents.filter(a=>a.online).length} de {visibleAgents.length} agentes online · Chokidar FS Watch ativo
          </div>
        </div>
        <button onClick={onRegisterAgent} style={{
          display:'flex', alignItems:'center', gap:6,
          background:`linear-gradient(135deg,${C.accent},${C.blue})`,
          border:'none', borderRadius:10, padding:'6px 12px',
          color:'#000', fontSize:12.5, fontWeight:700, cursor:'pointer',
        }}>+ Novo Agente</button>
      </div>

      <div style={{ display:'grid', gridTemplateColumns:'1fr 340px', gap:'1rem' }}>
        {/* Agent list */}
        <Panel>
          <PanelHead icon="🟢" title="Status dos Agentes" />
          {visibleAgents.map((a, i) => (
            <div key={a.id} onClick={() => showToast(`Agente: ${a.id}`)}
              style={{ display:'flex', alignItems:'center', gap:10, padding:'12px 1.25rem',
                borderBottom: i<visibleAgents.length-1?`1px solid rgba(30,34,53,.7)`:'none',
                cursor:'pointer' }}
              onMouseEnter={e=>e.currentTarget.style.background=C.surface2}
              onMouseLeave={e=>e.currentTarget.style.background=''}>
              <div style={{ width:36, height:36, borderRadius:9, display:'flex',
                alignItems:'center', justifyContent:'center', fontSize:16, flexShrink:0,
                background:'rgba(0,229,176,.08)' }}>🤖</div>
              <div style={{ flex:1, minWidth:0 }}>
                <div style={{ fontSize:13, fontWeight:600, fontFamily:'JetBrains Mono,monospace',
                  overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap',
                  marginBottom:2 }}>{a.id}</div>
                <div style={{ fontSize:11, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
                  {a.hostname} · <span style={{ color:envColor(a.env) }}>{a.env}</span>
                </div>
              </div>
              <div style={{ fontFamily:'JetBrains Mono,monospace', fontSize:11,
                textAlign:'right', color:C.muted2 }}>
                <div style={{ fontSize:12, fontWeight:700,
                  color: !a.online?C.muted : a.cpu>4?C.red : a.cpu>3?C.yellow : C.accent }}>
                  {a.online ? `${a.cpu}%` : '—'}
                </div>
                <div style={{ color:C.muted }}>{a.last}</div>
              </div>
              <div style={{ width:8, height:8, borderRadius:'50%', flexShrink:0,
                background: a.online?C.accent:C.red,
                boxShadow:`0 0 6px ${a.online?C.accent:C.red}` }} />
            </div>
          ))}
        </Panel>

        {/* Bar chart */}
        <Panel>
          <PanelHead icon="📊" title="Métricas por Agente" />
          <div style={{ padding:'1rem 1.25rem' }}>
            <svg viewBox="0 0 300 200" width="100%" style={{ display:'block' }}>
              <defs>
                <linearGradient id="barGrad2" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor="#00E5B0"/>
                  <stop offset="100%" stopColor="#4D8EFF"/>
                </linearGradient>
              </defs>
              <line x1="50" y1="10" x2="50" y2="170" stroke="#1E2235" strokeWidth="1"/>
              <line x1="50" y1="170" x2="295" y2="170" stroke="#1E2235" strokeWidth="1"/>
              {barData.map((b, i) => (
                <g key={b.label}>
                  <rect x={60+i*40} y={170-b.h} width="28" height={b.h} rx="4"
                    fill={b.offline?'#252840':'url(#barGrad2)'} opacity={b.offline?.8:.9}/>
                  <text x={74+i*40} y="185" fontSize="8" fill={b.offline?C.red:'#6B7099'}
                    fontFamily="JetBrains Mono" textAnchor="middle">{b.label}</text>
                  <text x={74+i*40} y={170-b.h-4} fontSize="9"
                    fill={b.offline?C.red:'#E8EAF2'}
                    fontFamily="JetBrains Mono" textAnchor="middle">
                    {b.offline?'OFF':b.count}
                  </text>
                </g>
              ))}
            </svg>
            <div style={{ marginTop:8, padding:10, background:'rgba(0,229,176,.05)',
              border:'1px solid rgba(0,229,176,.15)', borderRadius:8,
              fontFamily:'JetBrains Mono,monospace', fontSize:11.5, color:C.muted2, lineHeight:1.7 }}>
              SLA: CPU &lt; 5% · Latência &lt; 500ms · Backoff 1s→2s→4s→máx 5min
            </div>
          </div>
        </Panel>
      </div>
    </div>
  )
}

// ── PAGE: RULES ───────────────────────────────────────────────
function PageRules({ show, rules = [] }) {
  if (!show) return null
  const headers = ['Rule ID','Padrão','Severidade','Backup','Remediação','Detecções 24h','Status']
  return (
    <div>
      <div style={{ marginBottom:'1.75rem' }}>
        <div style={{ fontSize:22, fontWeight:800, letterSpacing:'-.02em',
          color:C.text, marginBottom:4 }}>Regras de Detecção (Regex)</div>
        <div style={{ fontSize:13, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
          Responsável: Caio Cerqueira & André Rocha · {rules.length} regras ativas
        </div>
      </div>
      <Panel>
        <div style={{ overflowX:'auto' }}>
          <table style={{ width:'100%', borderCollapse:'collapse' }}>
            <thead>
              <tr>{headers.map(h => (
                <th key={h} style={{ padding:'10px 1.25rem', textAlign:'left', fontSize:10.5,
                  fontWeight:700, letterSpacing:'.1em', textTransform:'uppercase',
                  color:C.muted, fontFamily:'JetBrains Mono,monospace',
                  borderBottom:`1px solid ${C.border}`, whiteSpace:'nowrap' }}>{h}</th>
              ))}</tr>
            </thead>
            <tbody>
              {rules.map((r, i) => (
                <tr key={r.id} style={{ borderBottom: i<rules.length-1?`1px solid rgba(30,34,53,.7)`:'none' }}
                  onMouseEnter={e=>[...e.currentTarget.cells].forEach(c=>c.style.background=C.surface2)}
                  onMouseLeave={e=>[...e.currentTarget.cells].forEach(c=>c.style.background='')}>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:12.5, color:C.blue }}>{r.id}</td>
                  <td style={{ padding:'11px 1.25rem' }}>
                    <code style={{ fontFamily:'JetBrains Mono,monospace', fontSize:11, color:C.muted2,
                      background:C.surface3, padding:'2px 8px', borderRadius:4 }}>{r.pattern}</code>
                  </td>
                  <td style={{ padding:'11px 1.25rem' }}><SevBadge s={r.sev} /></td>
                  <td style={{ padding:'11px 1.25rem' }}><PolicyBadge allowed={getRulePolicy(r.id).backup} /></td>
                  <td style={{ padding:'11px 1.25rem' }}><PolicyBadge allowed={getRulePolicy(r.id).remediation} /></td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontWeight:700 }}>{r.count}</td>
                  <td style={{ padding:'11px 1.25rem' }}>
                    <StatusBadge s={r.active?'RESOLVED':'IGNORED'} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div style={{ padding:'1rem 1.25rem', borderTop:`1px solid ${C.border}`,
          fontFamily:'JetBrains Mono,monospace', fontSize:11.5, color:C.muted2, lineHeight:1.7 }}>
          <span style={{ color:C.accent, fontWeight:700 }}>Técnicas:</span>
          {' '}Expressões regulares calibradas · Análise de entropia · Deduplicação SHA-256 · Falso positivo SLA &lt; 2%
        </div>
      </Panel>
    </div>
  )
}

// ── PAGE: AUDIT ───────────────────────────────────────────────
function PageAudit({ show, logs = [] }) {
  if (!show) return null
  const headers = ['Timestamp','Ação','Recurso','Usuário / Agente','IP']
  return (
    <div>
      <div style={{ marginBottom:'1.75rem' }}>
        <div style={{ fontSize:22, fontWeight:800, letterSpacing:'-.02em',
          color:C.text, marginBottom:4 }}>Audit Log Imutável</div>
        <div style={{ fontSize:13, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
          Todas as ações do sistema · Log sem permissão de DELETE (PostgreSQL)
        </div>
      </div>
      <Panel>
        <div style={{ overflowX:'auto' }}>
          <table style={{ width:'100%', borderCollapse:'collapse' }}>
            <thead>
              <tr>{headers.map(h => (
                <th key={h} style={{ padding:'10px 1.25rem', textAlign:'left', fontSize:10.5,
                  fontWeight:700, letterSpacing:'.1em', textTransform:'uppercase',
                  color:C.muted, fontFamily:'JetBrains Mono,monospace',
                  borderBottom:`1px solid ${C.border}`, whiteSpace:'nowrap' }}>{h}</th>
              ))}</tr>
            </thead>
            <tbody>
              {logs.map((l, i) => (
                <tr key={i} style={{ borderBottom: i<logs.length-1?`1px solid rgba(30,34,53,.7)`:'none' }}
                  onMouseEnter={e=>[...e.currentTarget.cells].forEach(c=>c.style.background=C.surface2)}
                  onMouseLeave={e=>[...e.currentTarget.cells].forEach(c=>c.style.background='')}>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11, color:C.muted }}>{l.ts}</td>
                  <td style={{ padding:'11px 1.25rem' }}>
                    <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:11,
                      fontWeight:700, color:actionColor(l.action) }}>{l.action}</span>
                  </td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11 }}>{l.resource}</td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11, color:C.muted2 }}>{l.actor}</td>
                  <td style={{ padding:'11px 1.25rem', fontFamily:'JetBrains Mono,monospace',
                    fontSize:11, color:C.muted }}>{l.ip}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div style={{ padding:'1rem 1.25rem',
          background:'rgba(255,154,60,.04)', borderTop:`1px solid rgba(255,154,60,.15)` }}>
          <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:11.5, color:C.muted2, lineHeight:1.7 }}>
            <span style={{ color:C.orange, fontWeight:700 }}>🔒 Imutabilidade:</span>
            {' '}O usuário de banco possui apenas INSERT + SELECT na tabela LogAuditoria.
            DELETE e UPDATE são revogados via PostgreSQL REVOKE (RNF11).
          </span>
        </div>
      </Panel>
    </div>
  )
}

// ── PAGE: API DOCS ────────────────────────────────────────────
function PageApi({ show }) {
  if (!show) return null

  const endpoints = [
    { method:'POST', path:'/alerts',             color:C.accent,  bdr:'rgba(0,229,176,.3)',  desc:'Recebe alertas do agente. Requer X-Agent-Token + HMAC-SHA256. Payload cifrado com RSA-4096.' },
    { method:'GET',  path:'/alerts',             color:C.blue,    bdr:'rgba(77,142,255,.3)', desc:'Lista alertas com paginação e filtros por severity, status e rule_id. JWT obrigatório.' },
    { method:'PUT',  path:'/alerts/:id',         color:C.orange,  bdr:'rgba(255,154,60,.3)', desc:'Atualiza status do alerta (RESOLVED / IGNORED). Gera entrada no Audit Log.' },
    { method:'GET',  path:'/dashboard/summary',  color:C.purple,  bdr:'rgba(155,109,255,.3)',desc:'KPIs executivos: totais por severidade, agentes online, latência média, taxa de falsos positivos.' },
    { method:'GET',  path:'/dashboard/timeline', color:C.blue,    bdr:'rgba(77,142,255,.3)', desc:'Série temporal para gráficos. Params: interval, granularity.' },
    { method:'POST', path:'/agents/register',    color:C.accent,  bdr:'rgba(0,229,176,.3)',  desc:'Registra novo agente. Retorna agent_token (salvar como env var!) e chave pública RSA-4096.' },
  ]

  const slaItems = [
    { name:'Latência máx detecção', value:'<500ms',     color:C.accent },
    { name:'Taxa falso positivo',   value:'<2%',        color:C.accent },
    { name:'Rate limit por agente', value:'100 req/min',color:C.accent },
    { name:'JWT expira',            value:'30 min',     color:C.yellow },
    { name:'Criptografia payload',  value:'RSA-4096',   color:C.accent },
    { name:'Integridade',           value:'HMAC-SHA256',color:C.accent },
  ]

  return (
    <div>
      <div style={{ marginBottom:'1.75rem' }}>
        <div style={{ fontSize:22, fontWeight:800, letterSpacing:'-.02em',
          color:C.text, marginBottom:4 }}>API Reference</div>
        <div style={{ fontSize:13, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>
          Sentinela DevSecOps API v1.0 · Spring Boot 3 · Java 17
        </div>
      </div>

      {/* Endpoint cards */}
      <div style={{ display:'grid', gridTemplateColumns:'repeat(3,1fr)', gap:'1rem',
        marginBottom:'1rem' }}>
        {endpoints.map(e => (
          <Panel key={e.path+e.method} style={{ borderColor:e.bdr }}>
            <div style={{ padding:'1rem 1.25rem', borderBottom:`1px solid ${e.bdr}`,
              display:'flex', alignItems:'center', gap:8 }}>
              <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:11, fontWeight:700,
                padding:'2px 7px', borderRadius:4, background:`${e.color}22`,
                color:e.color }}>{e.method}</span>
              <span style={{ fontFamily:'JetBrains Mono,monospace', fontSize:12,
                fontWeight:600, color:e.color }}>{e.path}</span>
            </div>
            <div style={{ padding:'1rem', fontFamily:'JetBrains Mono,monospace',
              fontSize:12, color:C.muted2, lineHeight:1.7 }}>{e.desc}</div>
          </Panel>
        ))}
      </div>

      {/* SLA */}
      <Panel>
        <PanelHead icon="⚠️" title="SLA & Limites" />
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:1, background:C.border }}>
          {slaItems.map(s => (
            <div key={s.name} style={{ background:C.surface, padding:'.9rem 1.1rem',
              display:'flex', flexDirection:'column', gap:4 }}>
              <span style={{ fontSize:11, color:C.muted, fontFamily:'JetBrains Mono,monospace' }}>{s.name}</span>
              <span style={{ fontSize:17, fontWeight:800, fontFamily:'JetBrains Mono,monospace',
                color:s.color }}>{s.value}</span>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  )
}

// ── ROOT APP ──────────────────────────────────────────────────
export default function App() {
  const [loggedIn, setLoggedIn] = useState(false)
  const [username, setUsername] = useState('')
  const [loginPrefill, setLoginPrefill] = useState('')
  const [sessionExpiresAt, setSessionExpiresAt] = useState('')
  const [recentAccounts, setRecentAccounts] = useState(() => loadRecentAccounts())
  const [page, setPage]         = useState('dashboard')
  const [alerts, setAlerts]     = useState([])
  const [selectedProjectKey, setSelectedProjectKey] = useState('ALL')
  const [agents, setAgents]     = useState([])
  const [rules, setRules]       = useState([])
  const [auditLogs, setAuditLogs] = useState([])
  const [summary, setSummary]   = useState(null)
  const [isMobile, setIsMobile] = useState(false)
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [authReady, setAuthReady] = useState(false)
  const { toasts, show: showToast } = useToast()
  const refreshLock = useRef(false)
  const refreshPending = useRef(false)

  const handleJwtExpire = useCallback(() => {
    api.logout()
    setSessionExpiresAt('')
    showToast('⏱ Sessão expirada. Faça login novamente.', 'error')
    setTimeout(() => setLoggedIn(false), 2000)
  }, [showToast])

  // JWT countdown
  const jwt = useJwt(loggedIn, sessionExpiresAt, handleJwtExpire)
  // Responsive
  useEffect(() => {
    const check = () => setIsMobile(window.innerWidth < 768)
    check()
    window.addEventListener('resize', check)
    return () => window.removeEventListener('resize', check)
  }, [])

  useEffect(() => {
    const session = api.getSession()
    if (session?.loggedIn && session.username) {
      setUsername(session.username)
      setLoggedIn(true)
      setSessionExpiresAt(session.expiresAt ?? '')
      setRecentAccounts(rememberRecentAccount(session.username))
    }
    if (!session?.loggedIn) {
      const recent = loadRecentAccounts()
      setRecentAccounts(recent)
      setLoginPrefill(recent[0] ?? '')
      setSessionExpiresAt('')
    }
    setAuthReady(true)
  }, [])

  useEffect(() => {
    if (!authReady || !loggedIn) return

    const syncSessionExpiry = () => {
      const current = api.getSession()
      const nextExpiresAt = String(current?.expiresAt ?? '')
      if (nextExpiresAt && nextExpiresAt !== sessionExpiresAt) {
        setSessionExpiresAt(nextExpiresAt)
      }
    }

    syncSessionExpiry()
    const intervalId = window.setInterval(syncSessionExpiry, 1000)
    return () => window.clearInterval(intervalId)
  }, [authReady, loggedIn, sessionExpiresAt])

  const loadApiData = useCallback(async () => {
    const [
      summaryResult,
      alertsResult,
      agentsResult,
      rulesResult,
      auditLogsResult,
      backupsResult,
    ] = await Promise.allSettled([
      api.getDashboardSummary(),
      api.getAllAlerts(),
      api.getAgents(),
      api.getRules(),
      api.getAuditLogs(),
      api.getUserBackups(),
    ])

    const summaryData = summaryResult.status === 'fulfilled' ? summaryResult.value : null
    const alertsData = alertsResult.status === 'fulfilled' ? alertsResult.value : { content: [] }
    const agentsData = agentsResult.status === 'fulfilled' ? agentsResult.value : []
    const rulesData = rulesResult.status === 'fulfilled' ? rulesResult.value : []
    const auditLogData = auditLogsResult.status === 'fulfilled' ? auditLogsResult.value : []
    const storedBackups = backupsResult.status === 'fulfilled' ? backupsResult.value : {}
    const rawAlerts = (alertsData?.content ?? alertsData ?? [])
    const nextBackups = { ...storedBackups }
    const discoveredBackups = {}

    for (const alert of rawAlerts) {
      if (alert?.id && (alert.backupCreated || alert.backupPath || alert.backupContent) && !nextBackups[alert.id]) {
        discoveredBackups[alert.id] = {
          backupCreated: Boolean(alert.backupCreated),
          backupPath: alert.backupPath ?? '',
          backupContent: alert.backupContent ?? '',
          savedAt: new Date().toISOString(),
        }
        nextBackups[alert.id] = discoveredBackups[alert.id]
      }
    }

    if (Object.keys(discoveredBackups).length > 0) {
      try {
        await api.saveUserBackups(nextBackups)
      } catch (err) {
        console.warn('[App] Nao foi possivel persistir backups do usuario:', err)
      }
    }

    setSummary(summaryData ?? deriveFreshSummary(rawAlerts, agentsData ?? [], null))
    setAlerts(rawAlerts.map(alert => mapAlertForAccount(alert, nextBackups[alert.id])))
    setAgents((agentsData ?? []).map(mapAgentStatus))
    setRules(rulesData ?? [])
    setAuditLogs(auditLogData ?? [])
  }, [username])

  const refreshApiData = useCallback(async (message = 'Dados atualizados pela API.') => {
    if (!api.getSession()?.loggedIn) {
      refreshPending.current = false
      return
    }
    if (refreshLock.current) {
      refreshPending.current = true
      return
    }
    refreshLock.current = true

    try {
      await loadApiData()
      if (message) {
        showToast(message)
      }
    } catch (err) {
      showToast(`Nao foi possivel atualizar os dados: ${err.message}`, 'error')
    } finally {
      refreshLock.current = false
      if (refreshPending.current && api.getSession()?.loggedIn) {
        refreshPending.current = false
        void refreshApiData('')
      }
    }
  }, [loadApiData, showToast])

  useEffect(() => {
    if (!authReady || !loggedIn || !username) return
    refreshApiData('')
  }, [authReady, loggedIn, refreshApiData, username])

  useEffect(() => {
    if (!authReady || !loggedIn || !username) return

    if (typeof window.EventSource === 'undefined') return

    let source = null
    let cancelled = false
    let retryTimer = null

    const handleRealtimeUpdate = () => {
      refreshApiData('')
    }

    const stopSource = () => {
      if (!source) return
      source.removeEventListener('alert', handleRealtimeUpdate)
      source.removeEventListener('connected', handleRealtimeUpdate)
      source.close()
      source = null
    }

    const scheduleReconnect = () => {
      if (cancelled) return
      if (retryTimer) {
        window.clearTimeout(retryTimer)
      }
      retryTimer = window.setTimeout(() => {
        retryTimer = null
        void connectStream()
      }, 3000)
    }

    const connectStream = async () => {
      try {
        const ticket = await api.createAlertStreamTicket()
        if (cancelled) return

        const streamToken = String(ticket?.streamToken ?? ticket?.stream_token ?? '').trim()
        if (!streamToken) return

        const streamUrl = `${API_BASE_URL}/stream/alerts?stream_token=${encodeURIComponent(streamToken)}`
        source = new EventSource(streamUrl)
        source.addEventListener('alert', handleRealtimeUpdate)
        source.addEventListener('connected', handleRealtimeUpdate)
        source.onerror = () => {
          stopSource()
          scheduleReconnect()
        }
      } catch (err) {
        console.warn('[App] Nao foi possivel criar ticket SSE:', err)
        scheduleReconnect()
      }
    }

    void connectStream()

    return () => {
      cancelled = true
      if (retryTimer) {
        window.clearTimeout(retryTimer)
        retryTimer = null
      }
      stopSource()
    }
  }, [authReady, loggedIn, refreshApiData, username])

  useEffect(() => {
    if (!authReady || !loggedIn || !username) return

    let alive = true
    const refresh = () => {
      if (!alive) return
      refreshApiData('')
    }

    const intervalId = window.setInterval(refresh, 3000)
    const handleFocus = () => refresh()

    window.addEventListener('focus', handleFocus)

    return () => {
      alive = false
      window.clearInterval(intervalId)
      window.removeEventListener('focus', handleFocus)
    }
  }, [authReady, loggedIn, refreshApiData, username])

  const login = async (user, pass) => {
    try {
      const data = await api.login(user, pass)
      setUsername(data.username ?? user)
      setLoggedIn(true)
      setSessionExpiresAt(data.expiresAt ?? '')
      const nextRecent = rememberRecentAccount(data.username ?? user)
      setRecentAccounts(nextRecent)
      setLoginPrefill('')
      showToast('Login realizado com sucesso.')
    } catch (err) {
      showToast(`Falha no login: ${err.message}`, 'error')
      throw err
    }
  }
  const register = async (user, pass) => {
    try {
      const data = await api.register(user, pass)
      setUsername(data.username ?? user)
      setLoggedIn(true)
      setSessionExpiresAt(data.expiresAt ?? '')
      const nextRecent = rememberRecentAccount(data.username ?? user)
      setRecentAccounts(nextRecent)
      setLoginPrefill('')
      showToast('Conta criada com sucesso.')
    } catch (err) {
      showToast(`Falha ao criar conta: ${err.message}`, 'error')
      throw err
    }
  }
  const logout = () => {
    api.logout()
    refreshPending.current = false
    setLoggedIn(false)
    setSessionExpiresAt('')
    setPage('dashboard')
    setUsername('')
    setAlerts([])
    setAgents([])
    setRules([])
    setAuditLogs([])
    setSummary(null)
    setSelectedProjectKey('ALL')
    setSidebarOpen(false)
  }
  const switchAccount = () => {
    setLoginPrefill(username)
    logout()
  }
  const refresh = async () => {
    await refreshApiData('Dados atualizados pela API.')
  }
  const scan = () => showToast('▶ Scan manual iniciado! Aguarde…')

  const resolveAlert = async (id) => {
    const updated = await api.updateAlert(id, 'RESOLVED')
    if (updated?.backupCreated || updated?.backupPath || updated?.backupContent) {
      await api.mergeUserBackup(updated.id, {
        backupCreated: updated.backupCreated,
        backupPath: updated.backupPath,
        backupContent: updated.backupContent,
      })
    }
    await loadApiData()
    showToast(`Alerta ${id} marcado como resolvido.`)
  }

  const registerAgent = async () => {
    const name = window.prompt('Nome do agente Node.js')
    if (!name) return
    const environment = window.prompt('Ambiente (DEVELOPMENT, STAGING ou PRODUCTION)', 'DEVELOPMENT') ?? 'DEVELOPMENT'
    try {
      const registered = await api.registerAgent(name, environment)
      await api.getAgentStatus(registered.agentId)
      await loadApiData()
      showToast(`Agente registrado: ${registered.agentId}. Salve o agent_token no .env do Node.`)
    } catch (err) {
      showToast(`Falha ao registrar agente: ${err.message}`, 'error')
    }
  }

  if (!loggedIn) return (
    <>
      <AuthPage
        onLogin={login}
        onRegister={register}
        recentAccounts={recentAccounts}
        initialUsername={loginPrefill}
      />
      <ToastContainer toasts={toasts} />
    </>
  )

  const mainML = isMobile ? 0 : 240
  const projectCatalog = buildProjectCatalog(alerts)

  return (
    <div style={{ background:C.bg, color:C.text, minHeight:'100vh',
      fontFamily:'Syne,sans-serif', fontSize:14, display:'flex',
      overflowX:'auto' }}>
      <div aria-hidden="true" style={{
        position:'fixed', inset:0, pointerEvents:'none', zIndex:0,
        background:'radial-gradient(circle at 18% 10%, rgba(19,229,198,.12), transparent 18%), radial-gradient(circle at 85% 12%, rgba(75,140,255,.12), transparent 16%), radial-gradient(circle at 50% 88%, rgba(124,98,255,.10), transparent 20%)',
      }} />
      <div aria-hidden="true" style={{
        position:'fixed', inset:0, pointerEvents:'none', zIndex:0,
        background:'linear-gradient(180deg, rgba(255,255,255,.018), transparent 30%, rgba(255,255,255,.01))',
        opacity:.7,
      }} />

      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Syne:wght@400;600;700;800&display=swap');
        *{box-sizing:border-box;margin:0;padding:0;}
        html{scroll-behavior:smooth;}
        ::-webkit-scrollbar{width:5px;}
        ::-webkit-scrollbar-track{background:#05070B;}
        ::-webkit-scrollbar-thumb{background:#2A3150;border-radius:3px;}
        @keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
        @keyframes toastIn{from{transform:translateX(40px);opacity:0}to{transform:translateX(0);opacity:1}}
        @media(max-width:1000px){
          .grid-resp{grid-template-columns:1fr!important;}
        }
        @media(max-width:1100px){
          .kpi-resp{grid-template-columns:repeat(2,1fr)!important;}
        }
        @media(max-width:700px){
          .kpi-resp{grid-template-columns:1fr!important;}
        }
        @media(max-width:900px){
          .ep-resp{grid-template-columns:repeat(2,1fr)!important;}
        }
        @media(max-width:600px){
          .ep-resp{grid-template-columns:1fr!important;}
        }
        input:focus{border-color:#13E5C6!important; box-shadow:0 0 0 3px rgba(19,229,198,.12);}
        button:focus{outline:none;}
      `}</style>

      <Sidebar page={page} setPage={setPage} username={username} onLogout={logout}
        alerts={alerts} agents={agents} isMobile={isMobile}
        open={sidebarOpen} onClose={() => setSidebarOpen(false)} />

      <div style={{ marginLeft:mainML, flex:1, display:'flex', flexDirection:'column', minWidth:0, position:'relative', zIndex:1 }}>
        <Topbar page={page} username={username} onRefresh={refresh} onScan={scan}
          onSwitchAccount={switchAccount}
          isMobile={isMobile} onMenuClick={() => setSidebarOpen(o=>!o)} />

        <main style={{ marginTop:56, padding: isMobile?'1.5rem 1rem':'2rem 1.75rem',
          flex:1, overflowX:'auto', minWidth:0, position:'relative' }}>
          <PageDashboard show={page==='dashboard'} jwt={jwt} summary={summary} alerts={alerts} agents={agents}
            projectCatalog={projectCatalog} selectedProjectKey={selectedProjectKey} onSelectProject={setSelectedProjectKey} />
          <PageAlerts   show={page==='alerts'}    alerts={alerts} setAlerts={setAlerts} showToast={showToast} onResolveAlert={resolveAlert}
            projectCatalog={projectCatalog} selectedProjectKey={selectedProjectKey} onSelectProject={setSelectedProjectKey} />
          <PageAgents   show={page==='agents'}    showToast={showToast} agents={agents} onRegisterAgent={registerAgent} />
          <PageRules    show={page==='rules'} rules={rules} />
          <PageAudit    show={page==='audit'} logs={auditLogs} />
          <PageApi      show={page==='api'} />
        </main>
      </div>

      <ToastContainer toasts={toasts} />
    </div>
  )
}
