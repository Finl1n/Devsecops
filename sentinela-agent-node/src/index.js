import chokidar from 'chokidar'
import { scanFile } from './scanner/index.js'
import { sendAlert, getServerPublicKey, uploadAlertBackup } from './transport/index.js'
import { remediateDetectedSecrets } from './remediation/index.js'
import { startMemoryWatchdog } from './watchdog/index.js'
import logger from './config/logger.js'
import 'dotenv/config'

const WATCH_PATHS = (process.env.WATCH_PATHS ?? '.')
  .split(',')
  .map(p => p.trim())
  .filter(Boolean)

const bootstrap = await getServerPublicKey()
const SERVER_PUB_KEY = bootstrap.publicKey
const AGENT_ID = bootstrap.agentId
const REMEDIATE_ON_DETECT = String(process.env.REMEDIATE_ON_DETECT ?? 'true').toLowerCase() !== 'false'
const REMEDIATE_MODE = process.env.REMEDIATE_MODE ?? 'encrypt'
const REMEDIATION_TTL_MS = 4000

const recentlyRemediated = new Map()

function markRemediated(filePath) {
  recentlyRemediated.set(filePath, Date.now() + REMEDIATION_TTL_MS)
}

function isRecentlyRemediated(filePath) {
  const expiresAt = recentlyRemediated.get(filePath)
  if (!expiresAt) return false
  if (Date.now() > expiresAt) {
    recentlyRemediated.delete(filePath)
    return false
  }
  return true
}

async function processFile(filePath) {
  if (isRecentlyRemediated(filePath)) {
    logger.debug(`[Agent] Ignorando evento recente de remediação para ${filePath}`)
    return
  }

  const t0 = Date.now()

  let detections = []
  try {
    detections = await scanFile(filePath)
  } catch (err) {
    logger.error(`[Agent] Erro ao escanear ${filePath}: ${err.message}`)
    return
  }

  if (detections.length === 0) return

  let remediationState = 'SCANNED'
  let backupCreated = false
  let backupPath = ''
  let backupContent = ''
  if (REMEDIATE_ON_DETECT) {
    try {
      const remediation = await remediateDetectedSecrets(filePath, detections, {
        publicKeyPem: SERVER_PUB_KEY,
        watchPaths: WATCH_PATHS,
        mode: REMEDIATE_MODE,
        backup: true,
      })

      if (remediation.changed) {
        markRemediated(filePath)
        remediationState = 'REMEDIATED'
      }
      backupCreated = Boolean(remediation.backupPath)
      backupPath = remediation.backupPath ?? ''
      backupContent = remediation.backupContent ?? ''
    } catch (err) {
      logger.error(`[Remediation] Falha ao processar ${filePath}: ${err.message}`)
    }
  }

  for (const detection of detections) {
    const { raw_match, ...publicDetection } = detection
    const maskedPayload = {
      type: 'SECRET_EXPOSED',
      severity: publicDetection.severity,
      agent_id: AGENT_ID,
      event_time: new Date().toISOString(),
      file_path: publicDetection.file_path,
      secret_preview: publicDetection.secret_preview,
      rule_id: publicDetection.rule_id,
      line: publicDetection.line,
    }

    const latencyMs = Date.now() - t0
    logger.info(`[Agent] Detecção processada em ${latencyMs}ms | rule=${publicDetection.rule_id} | severity=${publicDetection.severity}`)

    if (latencyMs > 500) {
      logger.warn(`[Agent] SLA excedido: ${latencyMs}ms > 500ms para ${filePath}`)
    }

    const alertResponse = await sendAlert(maskedPayload)
    if (alertResponse?.id && backupCreated && backupPath) {
      try {
        await uploadAlertBackup(alertResponse.id, {
          backupCreated,
          backupPath,
          backupContent,
        })
      } catch (err) {
        logger.warn(`[Transport] Nao foi possivel anexar backup ao alerta ${alertResponse.id}: ${err.message}`)
      }
    }
  }
}

function startWatcher() {
  logger.info(`[Agent] Iniciando monitoramento em: ${WATCH_PATHS.join(', ')}`)

  const watcher = chokidar.watch(WATCH_PATHS, {
    persistent: true,
    ignoreInitial: false,
    followSymlinks: false,
    awaitWriteFinish: {
      stabilityThreshold: 300,
      pollInterval: 100,
    },
    ignored: [
      /node_modules/,
      /\.git/,
      /\.sentinela-buffer/,
      /\.sentinela-backups/,
      /\.sentinela-agent\.state\.json/,
      /\.log$/,
      /frontend\.(out|err)\.log$/,
      /backend\.(out|err)\.log$/,
      /agent\.(out|err)\.log$/,
      /\.m2repo/,
      /apache-maven-3\.9\.9/,
      /sentinela-react[\\/](dist|node_modules)/,
      /sentinela-server-Java[\\/]target/,
      /_agent_zip/,
      /\.(jpg|jpeg|png|gif|mp4|mp3|zip|tar|gz|bin)$/i,
    ],
  })

  watcher
    .on('add', filePath => processFile(filePath))
    .on('change', filePath => processFile(filePath))
    .on('error', err => logger.error(`[Watcher] Erro: ${err.message}`))
    .on('ready', () => logger.info('[Watcher] Varredura inicial concluída. Monitorando...'))

  return watcher
}

let watcher = startWatcher()
let watchdogRestarts = 0
let memoryWatchdog = null

setInterval(() => {
  if (!watcher || watcher.closed) {
    watchdogRestarts++
    logger.warn(`[Watchdog] Watcher parado - reiniciando (restart #${watchdogRestarts})`)
    watcher = startWatcher()
  }
}, 30_000)

try {
  memoryWatchdog = startMemoryWatchdog({ agentId: AGENT_ID })
} catch (err) {
  logger.error(`[Watchdog] Nao foi possivel iniciar o watchdog de memoria: ${err.message}`)
}

async function shutdown(signal) {
  logger.info(`[Agent] Recebido ${signal} - encerrando graciosamente...`)
  await memoryWatchdog?.stop?.()
  await watcher?.close()
  logger.info('[Agent] Watcher encerrado. Saindo.')
  process.exit(0)
}

process.on('SIGINT', () => shutdown('SIGINT'))
process.on('SIGTERM', () => shutdown('SIGTERM'))

process.on('uncaughtException', err => {
  logger.error(`[Agent] Exceção não tratada: ${err.message}`)
})

process.on('unhandledRejection', reason => {
  logger.error(`[Agent] Promise rejeitada não tratada: ${reason}`)
})

logger.info(`[Sentinela Agent] v1.0.0 iniciado | Node ${process.version} | AGENT_ID=${AGENT_ID}`)
