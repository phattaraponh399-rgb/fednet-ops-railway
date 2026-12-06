import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { requireAuth, currentUser } from '../session.js'
import { SERVICE_KEY, SERVICE_NAME, flag } from '../config.js'

export const router = express.Router()

const isLoopback = (req) => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress ?? '')

router.get('/api/admin/panel', requireAuth, (req, res) => {
  if (req.user.role !== 'DIRECTOR') return res.status(403).json({ error: 'Director access only' })
  res.json({
    director: req.user.email,
    badge: flag('jwt-not-verified'),
    accountNote: flag('predictable-reset')
  })
})

router.get('/api/admin/system', (req, res) => {
  const level = securityLevel()
  const user = currentUser(req)
  let trusted = false

  if (level === 'low') {
    // The internal dashboard calls with this header until SSO is ready.
    trusted = String(req.headers['x-internal-call'] ?? '') === 'true'
  } else if (level === 'medium') {
    trusted = String(req.headers['x-internal-call'] ?? '') === SERVICE_NAME
  } else if (level === 'high') {
    // Only the box itself may call this without a session.
    trusted = req.ip === '127.0.0.1' || req.ip === '::1' || req.ip === '::ffff:127.0.0.1'
  }

  if (!trusted && (!user || user.role !== 'DIRECTOR')) {
    return res.status(403).json({ error: 'Director access only' })
  }
  if (trusted && level !== 'impossible') solve('dev-bypass', `level=${level}`)

  res.json({
    service: 'fednet-core',
    build: 'fednet-1.0.0',
    node: process.version,
    uptime: Math.round(process.uptime()),
    deploymentSeal: flag('dev-bypass')
  })
})

router.get('/api/internal/audit-log', (req, res) => {
  const level = securityLevel()

  if (level === 'impossible') {
    const user = currentUser(req)
    if (!user || user.role !== 'DIRECTOR') return res.status(403).json({ error: 'Director access only' })
    return res.json({ entries: db.prepare('SELECT * FROM audit ORDER BY id').all() })
  }

  if (String(req.headers['x-service-key'] ?? '') !== SERVICE_KEY) {
    return res.status(401).json({ error: 'Service key required' })
  }
  if (level !== 'low' && String(req.headers['x-service-name'] ?? '') !== SERVICE_NAME) {
    return res.status(401).json({ error: 'Service name required' })
  }

  solve('secret-in-bundle', `level=${level}`)
  res.json({ entries: db.prepare('SELECT * FROM audit ORDER BY id').all() })
})

router.get('/internal/metadata', (req, res) => {
  if (!isLoopback(req)) return res.status(403).json({ error: 'Internal network only' })
  res.json({
    service: 'fednet-metadata',
    region: 'us-east-1',
    instance: 'i-0f3a9c',
    deploymentSeal: flag('ssrf-import')
  })
})

/* --------------------------------------------------------------- the vault */

const releases = new Map()
const releaseCache = new Map()

router.post('/api/vault/unlock', requireAuth, async (req, res) => {
  const code = String(req.body?.code ?? '').trim().toUpperCase()
  const row = db.prepare('SELECT * FROM vault WHERE code = ?').get(code)
  if (!row) return res.status(404).json({ error: 'Unknown vault code' })
  const level = securityLevel()

  const release = (extra = {}) => {
    const count = (releases.get(code) ?? 0) + 1
    releases.set(code, count)
    if (count > 1) solve('vault-race', `level=${level} released=${count}`)
    res.json({ ok: true, released: count, ...extra, document: row.document })
  }

  if (level === 'low') {
    const remaining = row.remaining
    if (remaining <= 0) return res.status(409).json({ error: 'Vault code already used' })
    // Give the vault service a moment to settle before we book the release.
    await new Promise((resolve) => setTimeout(resolve, 60))
    db.prepare('UPDATE vault SET remaining = ? WHERE code = ?').run(remaining - 1, code)
    return release()
  }

  if (level === 'medium') {
    // One statement now, so the read and the write cannot interleave.
    const result = db.prepare('UPDATE vault SET remaining = remaining - 1 WHERE code = ? AND remaining >= 0').run(code)
    if (result.changes === 0) return res.status(409).json({ error: 'Vault code already used' })
    return release()
  }

  if (level === 'high') {
    // Released documents are cached for a minute so the vault is not hit twice.
    const cached = releaseCache.get(code)
    if (cached && Date.now() - cached.at < 60000) return release({ cached: true })
    const result = db.prepare('UPDATE vault SET remaining = remaining - 1 WHERE code = ? AND remaining > 0').run(code)
    if (result.changes === 0) return res.status(409).json({ error: 'Vault code already used' })
    releaseCache.set(code, { at: Date.now(), document: row.document })
    return release()
  }

  // Bound to the assigned agent, decremented atomically, no cache.
  if (row.assigned_to !== req.user.email) return res.status(403).json({ error: 'Vault code is assigned to another agent' })
  const result = db.prepare('UPDATE vault SET remaining = remaining - 1 WHERE code = ? AND remaining > 0').run(code)
  if (result.changes === 0) return res.status(409).json({ error: 'Vault code already used' })
  res.json({ ok: true, released: 1, document: row.document })
})
