import { buildApp } from './shared.mjs'

try {
  await buildApp()
  console.log('Frontend build completed.')
} catch (err) {
  console.error(err)
  process.exit(1)
}
