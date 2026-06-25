import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

export const projectRoot = path.resolve(process.cwd())
export const distDir = path.join(projectRoot, 'dist')
export const publicDir = path.join(projectRoot, 'public')
export const sourceDir = path.join(projectRoot, 'src')
export const indexHtmlPath = path.join(projectRoot, 'index.html')
export const bundlePath = path.join(distDir, 'assets', 'app.js')
export const apiBaseUrl = process.env.SENTINELA_API_BASE_URL ?? '/api/v1'

export async function runEsbuild(args) {
  await esbuild.build({
    absWorkingDir: projectRoot,
    entryPoints: ['src/main.jsx'],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2020',
    jsx: 'automatic',
    jsxImportSource: 'react',
    outfile: bundlePath,
    loader: { '.jsx': 'jsx' },
    define: {
      'import.meta.env.VITE_API_BASE_URL': JSON.stringify(apiBaseUrl),
    },
    minify: true,
  })
}

export async function copyPublicAssets() {
  try {
    await fs.cp(publicDir, distDir, { recursive: true, force: true })
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      throw err
    }
  }
}

export async function writeBundledHtml() {
  const source = await fs.readFile(indexHtmlPath, 'utf8')
  const html = source.replace('/src/main.jsx', '/assets/app.js')
  await fs.mkdir(distDir, { recursive: true })
  await fs.writeFile(path.join(distDir, 'index.html'), html, 'utf8')
}

export async function buildApp() {
  await fs.rm(distDir, { recursive: true, force: true })
  await fs.mkdir(path.join(distDir, 'assets'), { recursive: true })
  await copyPublicAssets()

  await runEsbuild()

  await writeBundledHtml()
}

export function getContentType(filePath) {
  const ext = path.extname(filePath).toLowerCase()
  return ({
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.json': 'application/json; charset=utf-8',
    '.txt': 'text/plain; charset=utf-8',
  }[ext] ?? 'application/octet-stream')
}

export async function fileExists(filePath) {
  try {
    const stat = await fs.stat(filePath)
    return stat.isFile()
  } catch {
    return false
  }
}
