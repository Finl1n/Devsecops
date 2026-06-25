import crypto from 'crypto'
import fs from 'fs/promises'
import os from 'os'
import path from 'path'
import logger from '../config/logger.js'

const DEFAULT_BACKUP_DIRNAME = '.sentinela-backups'
const DEFAULT_MODE = 'encrypt'

function getRulePolicy(ruleId) {
  switch (ruleId) {
    case 'PRIVATE_KEY_005':
      return {
        allowBackup: true,
        allowRemediation: true,
        reason: 'Chaves privadas podem ser copiadas para auditoria e também remediadas quando necessário.',
      }
    default:
      return {
        allowBackup: true,
        allowRemediation: true,
        reason: 'Politica padrao permite backup e remediacao.',
      }
  }
}

function resolveRoots(watchPaths = []) {
  return watchPaths
    .map(root => path.resolve(root))
    .filter(Boolean)
}

function resolveWorkspaceRoot(filePath, watchPaths = []) {
  const roots = resolveRoots(watchPaths)
  const normalizedFile = path.resolve(filePath)

  for (const root of roots) {
    const rootWithSep = root.endsWith(path.sep) ? root : `${root}${path.sep}`
    if (normalizedFile === root || normalizedFile.startsWith(rootWithSep)) {
      return root
    }
  }

  return path.dirname(normalizedFile)
}

function resolveBackupBaseDir() {
  return path.resolve(
    process.env.SENTINELA_BACKUP_DIR
      || path.join(os.homedir(), '.sentinela', 'backups')
  )
}

function isRemediableDetection(detection) {
  if (!detection) return false
  const policy = getRulePolicy(detection.rule_id)
  return policy.allowRemediation && typeof detection.raw_match === 'string' && detection.raw_match.length > 0
}

function buildReplacementToken(rawMatch, mode, ruleId) {
  if (mode === 'mask') {
    return '[SENTINELA_REDACTED]'
  }

  const digest = crypto
    .createHash('sha256')
    .update(String(rawMatch))
    .digest('hex')
    .slice(0, 24)

  return `SENTINELA_CIPHER[${ruleId}:${digest}]`
}

function buildBackupPreview(content, detections, maxContextLines = 3, maxSegments = 3) {
  const lines = String(content ?? '').split(/\r?\n/)
  const ranges = []
  const seenLines = new Set()

  for (const detection of [...detections]
    .filter(Boolean)
    .sort((a, b) => (a.line ?? 0) - (b.line ?? 0))
    .slice(0, maxSegments)) {
    const lineNumber = Number(detection.line ?? 0)
    if (lineNumber <= 0) continue

    const start = Math.max(0, lineNumber - 1 - maxContextLines)
    const end = Math.min(lines.length, lineNumber + maxContextLines)
    const key = `${start}:${end}`
    if (seenLines.has(key)) continue
    seenLines.add(key)
    ranges.push([start, end, lineNumber])
  }

  if (ranges.length === 0) {
    return lines.slice(0, Math.min(lines.length, 20)).join('\n')
  }

  return ranges.map(([start, end, lineNumber]) => {
    const block = lines.slice(start, end).map((line, idx) => {
      const absoluteLine = start + idx + 1
      return `${absoluteLine}: ${line}`
    }).join('\n')
    return `[# linha ${lineNumber}]\n${block}`
  }).join('\n\n---\n\n')
}

async function writeBackup(filePath, watchPaths) {
  const workspaceRoot = resolveWorkspaceRoot(filePath, watchPaths)
  const backupDir = path.join(resolveBackupBaseDir(), path.basename(workspaceRoot), DEFAULT_BACKUP_DIRNAME)
  const relative = path.relative(workspaceRoot, filePath)
  const safeRelative = relative && !relative.startsWith('..') ? relative : path.basename(filePath)
  const stamp = new Date().toISOString().replace(/[:.]/g, '-')
  const backupPath = path.join(backupDir, `${safeRelative}.${stamp}.bak`)

  await fs.mkdir(path.dirname(backupPath), { recursive: true })
  await fs.copyFile(filePath, backupPath)
  return backupPath
}

export async function remediateDetectedSecrets(filePath, detections, {
  publicKeyPem,
  watchPaths = [],
  mode = process.env.REMEDIATE_MODE ?? DEFAULT_MODE,
  backup = true,
} = {}) {
  if (!filePath || !Array.isArray(detections) || detections.length === 0) {
    return { changed: false, remediatedCount: 0, skippedCount: 0, backupPath: null, replacements: [] }
  }

  if (!publicKeyPem) {
    logger.warn(`[Remediation] Chave publica ausente; remediação ignorada para ${filePath}`)
    return { changed: false, remediatedCount: 0, skippedCount: detections.length, backupPath: null, replacements: [] }
  }

  const content = await fs.readFile(filePath, 'utf8')
  const backupAllowed = detections.some(detection => getRulePolicy(detection.rule_id).allowBackup)

  let backupPath = null
  if (backup && backupAllowed) {
    try {
      backupPath = await writeBackup(filePath, watchPaths)
    } catch (err) {
      logger.error(`[Remediation] Falha ao criar backup para ${filePath}: ${err.message}`)
      return {
        changed: false,
        remediatedCount: 0,
        skippedCount: detections.length,
        backupPath: null,
        replacements: [],
        error: err,
      }
    }
  }

  const ordered = [...detections]
    .filter(isRemediableDetection)
    .sort((a, b) => b.raw_match.length - a.raw_match.length)

  if (ordered.length === 0) {
    return {
      changed: false,
      remediatedCount: 0,
      skippedCount: detections.length,
      backupPath,
      backupContent: content,
      backupPreview: buildBackupPreview(content, detections),
      replacements: [],
    }
  }

  const seen = new Set()
  let nextContent = content
  const replacements = []

  for (const detection of ordered) {
    const rawMatch = detection.raw_match
    if (seen.has(rawMatch)) continue
    seen.add(rawMatch)

    if (!nextContent.includes(rawMatch)) continue

    const token = buildReplacementToken(rawMatch, mode, detection.rule_id)
    nextContent = nextContent.split(rawMatch).join(token)
    replacements.push({
      rule_id: detection.rule_id,
      line: detection.line,
      replacement: token,
    })
  }

  if (nextContent === content || replacements.length === 0) {
    return {
      changed: false,
      remediatedCount: 0,
      skippedCount: detections.length,
      backupPath,
      backupContent: content,
      backupPreview: buildBackupPreview(content, detections),
      replacements: [],
    }
  }

  await fs.writeFile(filePath, nextContent, 'utf8')

  logger.info(`[Remediation] ${replacements.length} segredo(s) cifrado(s) em ${path.basename(filePath)}${backupPath ? ` | backup: ${backupPath}` : ''}`)

  return {
    changed: true,
    remediatedCount: replacements.length,
    skippedCount: detections.length - replacements.length,
    backupPath,
    backupContent: content,
    backupPreview: buildBackupPreview(content, detections),
    replacements,
    mode,
  }
}
