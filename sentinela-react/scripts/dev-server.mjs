import http from 'node:http'
import https from 'node:https'
import { watch } from 'node:fs'
import path from 'node:path'
import fs from 'node:fs/promises'
import { buildApp, distDir, fileExists, getContentType, projectRoot } from './shared.mjs'

const port = Number(process.env.PORT ?? 5173)
const host = process.env.HOST ?? '127.0.0.1'
const backendOrigin = process.env.SENTINELA_BACKEND_ORIGIN ?? 'http://127.0.0.1:8080'
let buildTimer = null
let rebuilding = false
let pendingRebuild = false

async function readRequestBody(req) {
  const chunks = []
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
  }
  return chunks.length ? Buffer.concat(chunks) : undefined
}

async function proxyApi(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`)
  const target = new URL(url.pathname + url.search, backendOrigin)

  const method = req.method ?? 'GET'
  const hasBody = !['GET', 'HEAD'].includes(method.toUpperCase())
  const body = hasBody ? await readRequestBody(req) : undefined
  const headers = {}
  for (const [key, value] of Object.entries(req.headers)) {
    if (value == null) continue
    const lowered = key.toLowerCase()
    if (lowered === 'host' || lowered === 'connection' || lowered === 'content-length') continue
    headers[key] = Array.isArray(value) ? value.join(', ') : value
  }
  if (body) {
    headers['Content-Length'] = String(body.length)
  }

  await new Promise((resolve, reject) => {
    const requestModule = target.protocol === 'https:' ? https : http
    const proxyReq = requestModule.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        path: target.pathname + target.search,
        method,
        headers,
      },
      proxyRes => {
        const responseHeaders = { ...proxyRes.headers }
        delete responseHeaders['transfer-encoding']
        delete responseHeaders['content-length']
        res.writeHead(proxyRes.statusCode ?? 502, responseHeaders)
        proxyRes.pipe(res)
        proxyRes.on('end', resolve)
      },
    )

    proxyReq.on('error', reject)
    if (body) {
      proxyReq.write(body)
    }
    proxyReq.end()
  })
}

async function serveFile(req, res) {
  const urlPath = decodeURIComponent(new URL(req.url, `http://${req.headers.host}`).pathname)
  const candidate = urlPath === '/' ? path.join(distDir, 'index.html') : path.join(distDir, urlPath)
  const safePath = path.normalize(candidate)

  if (!safePath.startsWith(path.normalize(distDir))) {
    res.writeHead(403)
    res.end('Forbidden')
    return
  }

  let filePath = safePath
  if (!(await fileExists(filePath))) {
    filePath = path.join(distDir, 'index.html')
  }

  try {
    const content = await fs.readFile(filePath)
    res.writeHead(200, { 'Content-Type': getContentType(filePath) })
    res.end(content)
  } catch (err) {
    res.writeHead(500)
    res.end(err.message)
  }
}

async function rebuild() {
  if (rebuilding) {
    pendingRebuild = true
    return
  }

  rebuilding = true
  try {
    await buildApp()
    console.log(`[sentinela-react] Rebuilt at ${new Date().toLocaleTimeString()}`)
  } catch (err) {
    console.error('[sentinela-react] Build failed:', err)
  } finally {
    rebuilding = false
    if (pendingRebuild) {
      pendingRebuild = false
      await rebuild()
    }
  }
}

await buildApp()

const server = http.createServer((req, res) => {
  if ((req.url ?? '').startsWith('/api/v1/')) {
    void proxyApi(req, res).catch(err => {
      res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify({ message: err.message }))
    })
    return
  }

  void serveFile(req, res)
})

server.listen(port, host, () => {
  console.log(`[sentinela-react] Dev server running at http://${host}:${port}`)
})

const watchTargets = [
  path.join(projectRoot, 'src'),
  path.join(projectRoot, 'public'),
  path.join(projectRoot, 'index.html'),
]

for (const target of watchTargets) {
  watch(target, { recursive: true }, () => {
    clearTimeout(buildTimer)
    buildTimer = setTimeout(() => {
      void rebuild()
    }, 150)
  })
}

process.on('SIGINT', () => {
  server.close(() => process.exit(0))
})

process.on('SIGTERM', () => {
  server.close(() => process.exit(0))
})
