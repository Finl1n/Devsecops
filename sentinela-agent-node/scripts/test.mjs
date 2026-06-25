import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { buildEncryptedEnvelope } from '../src/crypto/index.js'

function makePublicKeyPem() {
  const { publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001,
  })

  return publicKey.export({ type: 'spki', format: 'pem' })
}

function main() {
  const payload = {
    agent_id: 'agent-demo-01',
    severity: 'HIGH',
    event_time: '2026-06-15T12:00:00.000Z',
    rule_id: 'GENERIC_SECRET_009',
    file_path: 'C:/demo/app.env',
  }

  const envelope = buildEncryptedEnvelope(payload, makePublicKeyPem(), 'super-secret-hmac')
  const serialized = JSON.stringify(envelope)
  const parsed = JSON.parse(serialized)

  assert.match(envelope.__rawPayload, /"agent_id":"agent-demo-01"/)
  assert.deepEqual(Object.keys(envelope).includes('__rawPayload'), false)
  assert.deepEqual(serialized.includes('__rawPayload'), false)
  assert.equal(parsed.__rawPayload, undefined)
  assert.match(parsed.data, /^HYBRID:/)

  console.log('Agent smoke test passed.')
}

main()
