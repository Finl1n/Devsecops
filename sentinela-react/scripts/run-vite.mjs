import { spawn } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

const viteBin = path.resolve(__dirname, '..', 'node_modules', 'vite', 'bin', 'vite.js')
const esbuildBinary = path.resolve(
  __dirname,
  '..',
  'node_modules',
  '@esbuild',
  'win32-x64',
  'esbuild.exe'
)

process.env.ESBUILD_BINARY_PATH = esbuildBinary

const child = spawn(process.execPath, [viteBin, ...process.argv.slice(2)], {
  cwd: path.resolve(__dirname, '..'),
  env: process.env,
  stdio: 'inherit',
  windowsHide: true,
})

child.on('error', err => {
  console.error(err)
  process.exit(1)
})

child.on('exit', code => {
  process.exit(code ?? 1)
})
