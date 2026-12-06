import crypto from 'node:crypto'
import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { currentUser, requireAuth, publicUser, issueToken } from '../session.js'
import { RESET_PEPPER } from '../config.js'

export const router = express.Router()

const resetTokens = new Map()

router.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body ?? {}
  const row = db.prepare('SELECT * FROM users WHERE email = ?').get(String(email ?? ''))
  if (!row || row.password !== password) return res.status(401).json({ error: 'Invalid credentials' })
  res.json({ token: issueToken(row), user: publicUser(row) })
})

router.post('/api/auth/reset', (req, res) => {
  const email = String(req.body?.email ?? '')
  const row = db.prepare('SELECT * FROM users WHERE email = ?').get(email)
  const silent = { ok: true, message: 'If the account exists a reset link was sent.' }
  if (!row) return res.json(silent)

  switch (securityLevel()) {
    case 'low': {
      // Deterministic so the flow can be tested without a mail server.
      return res.json({ ok: true, token: crypto.createHash('md5').update(email).digest('hex') })
    }
    case 'medium': {
      // Same token, but no longer echoed back in the response.
      return res.json(silent)
    }
    case 'high': {
      // Peppered, so it is no longer guessable from the email alone.
      return res.json(silent)
    }
    default: {
      resetTokens.set(crypto.randomBytes(24).toString('hex'), { email, expires: Date.now() + 15 * 60 * 1000 })
      return res.json(silent)
    }
  }
})

router.post('/api/auth/reset/confirm', (req, res) => {
  const { email, token, password } = req.body ?? {}
  const level = securityLevel()

  if (level === 'impossible') {
    const entry = resetTokens.get(String(token ?? ''))
    if (!entry || entry.email !== email || entry.expires < Date.now()) {
      return res.status(400).json({ error: 'Invalid or expired reset token' })
    }
    resetTokens.delete(String(token))
    if (!password) return res.status(400).json({ error: 'password is required' })
    db.prepare('UPDATE users SET password = ? WHERE email = ?').run(String(password), String(email))
    return res.json({ ok: true })
  }

  const expected = level === 'high'
    ? crypto.createHash('sha256').update(`${email}${RESET_PEPPER}`).digest('hex')
    : crypto.createHash('md5').update(String(email ?? '')).digest('hex')

  if (String(token ?? '') !== expected) return res.status(400).json({ error: 'Invalid or expired reset token' })
  if (!password) return res.status(400).json({ error: 'password is required' })
  solve('predictable-reset', `level=${level} email=${email}`)
  db.prepare('UPDATE users SET password = ? WHERE email = ?').run(String(password), String(email))
  res.json({ ok: true })
})

router.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: publicUser(currentUser(req) ?? req.user) })
})

router.patch('/api/me', requireAuth, (req, res) => {
  const body = req.body ?? {}
  const level = securityLevel()
  const columns = ['name', 'office', 'clearance', 'role']

  // The profile form posts the whole user object back, so whatever columns it
  // contains are the columns we save.
  const keys = Object.keys(body).filter((key) => columns.includes(key.toLowerCase()))
  let fields = keys

  if (level === 'medium') fields = keys.filter((key) => key !== 'role')
  if (level === 'high') fields = keys.filter((key) => key !== 'role' && key !== 'clearance')
  if (level === 'impossible') fields = ['name', 'office'].filter((key) => body[key] !== undefined)

  if (fields.length === 0) return res.status(400).json({ error: 'Nothing to update' })

  if (level !== 'impossible' && fields.some((key) => ['clearance', 'role'].includes(key.toLowerCase()))) {
    solve('mass-assignment', `level=${level} fields=${fields.join(',')}`)
  }

  db.prepare(`UPDATE users SET ${fields.map((f) => `${f} = ?`).join(', ')} WHERE id = ?`)
    .run(...fields.map((f) => String(body[f])), req.user.id)

  res.json({ user: publicUser(db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id)) })
})
