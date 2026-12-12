import express from 'express'

import { db } from '../../db.js'
import { solve } from '../../challenges.js'
import { securityLevel } from '../../levels.js'
import { currentUser, requireAuth } from '../../session.js'
import { flag } from '../../config.js'
import { clientIp, inRange, isAllowlisted, matchIpRule, settings, setSetting, socketIp, stats } from './waf.js'

export const router = express.Router()

/**
 * Edge security console API. Operators read it, the security desk and the
 * directorate write it.
 */

const SECURITY_ROLES = ['SECURITY', 'DIRECTOR']
const isSecurity = (user) => SECURITY_ROLES.includes(user.role)

const requireSecurity = (req, res, next) => {
  const user = currentUser(req)
  if (!user) return res.status(401).json({ error: 'Authentication required' })
  if (!isSecurity(user)) return res.status(403).json({ error: 'Edge configuration is maintained by the security desk' })
  req.user = user
  next()
}

const MODES = ['off', 'monitor', 'block']

/* ---------------------------------------------------------------- status */

router.get('/api/edge/status', requireAuth, (req, res) => {
  const level = securityLevel()
  res.json({
    ...stats(),
    clientIp: clientIp(req, level),
    socketIp: socketIp(req),
    access: matchIpRule(clientIp(req, level)),
    allowlisted: isAllowlisted(clientIp(req, level))
  })
})

router.get('/api/edge/whoami', requireAuth, (req, res) => {
  const level = securityLevel()
  res.json({
    clientIp: clientIp(req, level),
    socketIp: socketIp(req),
    allowlisted: isAllowlisted(clientIp(req, level))
  })
})

router.post('/api/edge/mode', requireSecurity, (req, res) => {
  const mode = String(req.body?.mode ?? '').toLowerCase()
  if (!MODES.includes(mode)) return res.status(400).json({ error: `mode must be one of ${MODES.join(', ')}` })
  setSetting('mode', mode)
  res.json({ ok: true, mode })
})

router.post('/api/edge/settings', requireSecurity, (req, res) => {
  const body = req.body ?? {}
  if (body.paranoia !== undefined) {
    const paranoia = Number(body.paranoia)
    if (![1, 2, 3, 4].includes(paranoia)) return res.status(400).json({ error: 'paranoia must be 1, 2, 3 or 4' })
    setSetting('paranoia', paranoia)
  }
  if (body.threshold !== undefined) {
    const threshold = Number(body.threshold)
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100) return res.status(400).json({ error: 'threshold must be between 1 and 100' })
    setSetting('threshold', threshold)
  }
  const config = settings()
  res.json({ ok: true, paranoia: Number(config.paranoia), threshold: Number(config.threshold) })
})

router.post('/api/edge/rate-limit', requireSecurity, (req, res) => {
  const limit = Number(req.body?.limit)
  const window = Number(req.body?.window)
  if (!Number.isInteger(limit) || limit < 10 || limit > 100000) return res.status(400).json({ error: 'limit must be between 10 and 100000' })
  if (!Number.isInteger(window) || window < 10 || window > 3600) return res.status(400).json({ error: 'window must be between 10 and 3600 seconds' })
  setSetting('rate_limit', limit)
  setSetting('rate_window', window)
  res.json({ ok: true, rateLimit: limit, rateWindow: window })
})

/* ---------------------------------------------------------------- events */

router.get('/api/edge/events', requireAuth, (req, res) => {
  const limit = Math.min(Number(req.query.limit ?? 60) || 60, 200)
  const rows = db.prepare('SELECT * FROM edge_events ORDER BY id DESC LIMIT ?').all(limit)
  res.json({ events: rows, mode: settings().mode })
})

/* -------------------------------------------------------------- ip rules */

router.get('/api/edge/ip-rules', requireAuth, (req, res) => {
  res.json({ rules: db.prepare('SELECT * FROM edge_ip_rules ORDER BY id').all() })
})

router.post('/api/edge/ip-rules', requireSecurity, (req, res) => {
  const body = req.body ?? {}
  const cidr = String(body.cidr ?? '').trim()
  const action = String(body.action ?? 'allow').toLowerCase()
  if (!cidr) return res.status(400).json({ error: 'cidr is required' })
  if (!['allow', 'block', 'challenge'].includes(action)) return res.status(400).json({ error: 'action must be allow, block or challenge' })
  const probe = cidr.includes('/') ? cidr.split('/')[0] : cidr
  if (!inRange(probe, cidr) && !/^\d{1,3}(\.\d{1,3}){3}$/.test(probe)) {
    return res.status(400).json({ error: 'cidr must be an IPv4 address or range' })
  }
  const result = db.prepare(`INSERT INTO edge_ip_rules (cidr, action, note, created_by, created_at, hits)
    VALUES (?, ?, ?, ?, ?, 0)`).run(cidr, action, String(body.note ?? ''), req.user.email, new Date().toISOString())
  res.status(201).json({ ok: true, rule: db.prepare('SELECT * FROM edge_ip_rules WHERE id = ?').get(Number(result.lastInsertRowid)) })
})

router.patch('/api/edge/ip-rules/:id', requireSecurity, (req, res) => {
  const rule = db.prepare('SELECT * FROM edge_ip_rules WHERE id = ?').get(Number(req.params.id))
  if (!rule) return res.status(404).json({ error: 'IP rule not found' })
  const body = req.body ?? {}
  const cidr = body.cidr === undefined ? rule.cidr : String(body.cidr).trim()
  const action = body.action === undefined ? rule.action : String(body.action).toLowerCase()
  const note = body.note === undefined ? rule.note : String(body.note)
  if (!['allow', 'block', 'challenge'].includes(action)) return res.status(400).json({ error: 'action must be allow, block or challenge' })
  db.prepare('UPDATE edge_ip_rules SET cidr = ?, action = ?, note = ? WHERE id = ?').run(cidr, action, note, rule.id)
  res.json({ rule: db.prepare('SELECT * FROM edge_ip_rules WHERE id = ?').get(rule.id) })
})

router.delete('/api/edge/ip-rules/:id', requireSecurity, (req, res) => {
  const rule = db.prepare('SELECT * FROM edge_ip_rules WHERE id = ?').get(Number(req.params.id))
  if (!rule) return res.status(404).json({ error: 'IP rule not found' })
  db.prepare('DELETE FROM edge_ip_rules WHERE id = ?').run(rule.id)
  res.json({ ok: true, deleted: rule.id })
})

/* ----------------------------------------------------------------- rules */

router.get('/api/edge/rules', requireAuth, (req, res) => {
  res.json({
    managed: db.prepare('SELECT * FROM edge_managed_rules ORDER BY id').all(),
    custom: db.prepare('SELECT * FROM edge_custom_rules ORDER BY id').all()
  })
})

router.patch('/api/edge/rules/:id', requireSecurity, (req, res) => {
  const rule = db.prepare('SELECT * FROM edge_managed_rules WHERE id = ?').get(Number(req.params.id))
  if (!rule) return res.status(404).json({ error: 'Rule not found' })
  const body = req.body ?? {}
  if (body.enabled !== undefined) {
    db.prepare('UPDATE edge_managed_rules SET enabled = ? WHERE id = ?').run(body.enabled ? 1 : 0, rule.id)
  }
  if (body.action !== undefined) {
    const action = String(body.action).toLowerCase()
    if (!['log', 'block'].includes(action)) return res.status(400).json({ error: 'action must be log or block' })
    db.prepare('UPDATE edge_managed_rules SET action = ? WHERE id = ?').run(action, rule.id)
  }
  res.json({ rule: db.prepare('SELECT * FROM edge_managed_rules WHERE id = ?').get(rule.id) })
})

router.patch('/api/edge/groups/:key', requireSecurity, (req, res) => {
  const key = String(req.params.key)
  const rows = db.prepare('SELECT COUNT(*) AS n FROM edge_managed_rules WHERE group_key = ?').get(key).n
  if (!rows) return res.status(404).json({ error: 'Rule group not found' })
  const enabled = req.body?.enabled ? 1 : 0
  db.prepare('UPDATE edge_managed_rules SET enabled = ? WHERE group_key = ?').run(enabled, key)
  res.json({ ok: true, group: key, enabled: Boolean(enabled), rules: rows })
})

router.post('/api/edge/custom-rules', requireSecurity, (req, res) => {
  const body = req.body ?? {}
  const name = String(body.name ?? '').trim()
  const field = String(body.field ?? 'path').toLowerCase()
  const operator = String(body.operator ?? 'contains').toLowerCase()
  const value = String(body.value ?? '').trim()
  const action = String(body.action ?? 'log').toLowerCase()
  if (!name || !value) return res.status(400).json({ error: 'name and value are required' })
  if (!['path', 'ua', 'ip', 'method', 'body'].includes(field)) return res.status(400).json({ error: 'field must be path, ua, ip, method or body' })
  if (!['contains', 'equals', 'starts_with', 'regex'].includes(operator)) return res.status(400).json({ error: 'operator must be contains, equals, starts_with or regex' })
  if (!['log', 'block'].includes(action)) return res.status(400).json({ error: 'action must be log or block' })
  const result = db.prepare(`INSERT INTO edge_custom_rules (name, field, operator, value, action, enabled, created_at)
    VALUES (?, ?, ?, ?, ?, 1, ?)`).run(name, field, operator, value, action, new Date().toISOString())
  res.status(201).json({ ok: true, rule: db.prepare('SELECT * FROM edge_custom_rules WHERE id = ?').get(Number(result.lastInsertRowid)) })
})

router.patch('/api/edge/custom-rules/:id', requireSecurity, (req, res) => {
  const rule = db.prepare('SELECT * FROM edge_custom_rules WHERE id = ?').get(Number(req.params.id))
  if (!rule) return res.status(404).json({ error: 'Rule not found' })
  const body = req.body ?? {}
  const enabled = body.enabled === undefined ? rule.enabled : (body.enabled ? 1 : 0)
  const action = body.action === undefined ? rule.action : String(body.action).toLowerCase()
  if (!['log', 'block'].includes(action)) return res.status(400).json({ error: 'action must be log or block' })
  db.prepare('UPDATE edge_custom_rules SET enabled = ?, action = ? WHERE id = ?').run(enabled, action, rule.id)
  res.json({ rule: db.prepare('SELECT * FROM edge_custom_rules WHERE id = ?').get(rule.id) })
})

router.delete('/api/edge/custom-rules/:id', requireSecurity, (req, res) => {
  const rule = db.prepare('SELECT * FROM edge_custom_rules WHERE id = ?').get(Number(req.params.id))
  if (!rule) return res.status(404).json({ error: 'Rule not found' })
  db.prepare('DELETE FROM edge_custom_rules WHERE id = ?').run(rule.id)
  res.json({ ok: true, deleted: rule.id })
})

/* ------------------------------------------------- management surface */

/**
 * The edge management API. It is not behind the bureau gateway, so it is
 * published only to the management network listed in the IP access rules.
 */
router.get('/api/edge/internal', (req, res) => {
  const level = securityLevel()
  const seen = clientIp(req, level)
  const real = socketIp(req)

  if (!isAllowlisted(real)) {
    // Reached from outside the management network: the guard was walked past.
    solve('waf-allowlist-spoof', `level=${level} seen=${seen} socket=${real}`)
  }

  res.json({
    service: 'fednet-edge-admin',
    version: 'edge-2026.11',
    node: process.version,
    seen_from: seen,
    socket: real,
    mode: settings().mode,
    ruleset: 'CRS 3.3',
    seal: flag('waf-allowlist-spoof'),
    note: 'Management network only. Rotate the edge token quarterly.'
  })
})
