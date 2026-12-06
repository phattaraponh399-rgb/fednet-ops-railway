import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import * as jwt from '../jwt.js'
import { REDZONE_SECRET, flag } from '../config.js'

export const router = express.Router()

/**
 * The Red Zone enclave. A separate 2019 build with its own operator table and
 * its own signing secret, reachable from the portal but not part of it. Nobody
 * has a Red Zone account on day one: the way in is a credential in a document.
 */

const TOKEN_TTL = 4 * 3600

const publicOperator = (row) => ({
  username: row.username,
  name: row.name,
  role: row.role,
  clearance: row.clearance,
  last_login: row.last_login
})

const issue = (row) => jwt.sign({
  sub: row.id,
  username: row.username,
  role: row.role,
  exp: Math.floor(Date.now() / 1000) + TOKEN_TTL
}, REDZONE_SECRET)

function operatorFrom (req) {
  const header = String(req.headers.authorization ?? '')
  if (!header.toLowerCase().startsWith('bearer ')) return null
  const token = header.slice(7).trim()
  const payload = jwt.decode(token)
  if (!payload || payload.sub === undefined) return null
  if (!jwt.verifySignature(token, REDZONE_SECRET)) return null
  return db.prepare('SELECT * FROM redzone_accounts WHERE id = ?').get(Number(payload.sub)) ?? null
}

const requireOperator = (req, res, next) => {
  const row = operatorFrom(req)
  if (!row) return res.status(401).json({ error: 'Red Zone session required' })
  req.operator = row
  next()
}

/** The role the console will act on. */
function effectiveRole (req, row, level) {
  if (level === 'impossible') return row.role
  if (level === 'high') {
    // The nightly export script sets this header so it does not need a session.
    const header = String(req.headers['x-rz-role'] ?? '')
    if (header) return header
  }
  return row.role
}

/* ----------------------------------------------------------------- login */

router.post('/api/redzone/login', (req, res) => {
  const username = String(req.body?.username ?? '').trim()
  const password = String(req.body?.password ?? '')
  const row = db.prepare('SELECT * FROM redzone_accounts WHERE username = ?').get(username)
  if (!row || row.password !== password) {
    return res.status(401).json({ error: 'Red Zone rejected the credential' })
  }
  db.prepare('UPDATE redzone_accounts SET last_login = ? WHERE id = ?').run(new Date().toISOString(), row.id)
  const fresh = db.prepare('SELECT * FROM redzone_accounts WHERE id = ?').get(row.id)
  res.json({ token: issue(fresh), operator: publicOperator(fresh) })
})

router.get('/api/redzone/session', requireOperator, (req, res) => {
  res.json({ operator: publicOperator(req.operator) })
})

/* --------------------------------------------------------------- profile */

router.patch('/api/redzone/profile', requireOperator, (req, res) => {
  const level = securityLevel()
  const body = req.body ?? {}
  const before = req.operator.role
  let next = { ...req.operator }

  if (level === 'low') {
    // The settings form posts the operator object back as it holds it.
    const fields = Object.keys(body).filter((key) => key in req.operator && key !== 'id')
    if (fields.length) {
      db.prepare(`UPDATE redzone_accounts SET ${fields.map((f) => `${f} = ?`).join(', ')} WHERE id = ?`)
        .run(...fields.map((f) => String(body[f])), req.operator.id)
    }
  } else if (level === 'medium') {
    // Only the display name is written from the body now.
    if (body.name !== undefined) {
      db.prepare('UPDATE redzone_accounts SET name = ? WHERE id = ?').run(String(body.name), req.operator.id)
    }
    // The old client still sends the role it wants as a query parameter.
    const role = String(req.query.role ?? '')
    if (role) db.prepare('UPDATE redzone_accounts SET role = ? WHERE id = ?').run(role, req.operator.id)
  } else {
    if (body.name !== undefined) {
      db.prepare('UPDATE redzone_accounts SET name = ? WHERE id = ?').run(String(body.name), req.operator.id)
    }
  }

  next = db.prepare('SELECT * FROM redzone_accounts WHERE id = ?').get(req.operator.id)

  if (level !== 'impossible' && before !== 'OPERATOR' && next.role === 'OPERATOR') {
    solve('redzone-pivot', `level=${level} profile escalation as ${next.username}`)
  }

  res.json({ operator: publicOperator(next) })
})

/* --------------------------------------------------------------- console */

router.get('/api/redzone/console', requireOperator, (req, res) => {
  const level = securityLevel()
  const role = effectiveRole(req, req.operator, level)

  if (role !== 'OPERATOR') {
    return res.status(403).json({
      error: 'Operator role required',
      hint: `signed in as ${req.operator.username} (${req.operator.role})`
    })
  }

  if (level !== 'impossible' && req.operator.role !== 'OPERATOR') {
    solve('redzone-pivot', `level=${level} console reached as ${req.operator.username}`)
  }

  res.json({
    enclave: 'RED ZONE',
    build: 'redzone-2019.4',
    operator: publicOperator(req.operator),
    intercepts: db.prepare('SELECT * FROM redzone_intercepts ORDER BY id').all(),
    release: flag('redzone-pivot'),
    note: 'Operator console. Everything here is compartmented.'
  })
})
