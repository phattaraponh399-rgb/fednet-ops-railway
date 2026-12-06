import crypto from 'node:crypto'
import { db } from './db.js'
import * as jwt from './jwt.js'
import { solve } from './challenges.js'
import { securityLevel } from './levels.js'

/**
 * Session handling. This is where the JWT ladder lives, because the token is
 * the feature: every request carries one so the API knows the caller's role.
 */

/**
 * The signing secret. At impossible the app keeps a per-boot secret so a token
 * signed with the committed development secret is rejected, but the secret has
 * to stay the same for the life of the process or every issued token dies.
 */
const bootSecrets = new Map()
const serverSecret = () => {
  if (process.env.JWT_SECRET) return process.env.JWT_SECRET
  if (securityLevel() !== 'impossible') return 'fednet-dev-secret-2026'
  if (!bootSecrets.has('impossible')) bootSecrets.set('impossible', crypto.randomBytes(32).toString('hex'))
  return bootSecrets.get('impossible')
}

export const publicUser = (row) => ({
  id: row.id,
  email: row.email,
  name: row.name,
  role: row.role,
  clearance: row.clearance,
  office: row.office
})

export function issueToken (row) {
  return jwt.sign({
    sub: row.id,
    email: row.email,
    role: row.role,
    clearance: row.clearance,
    jti: crypto.randomUUID(),
    exp: Math.floor(Date.now() / 1000) + 8 * 3600
  }, serverSecret())
}

export function currentUser (req) {
  const header = String(req.headers.authorization ?? '')
  if (!header.toLowerCase().startsWith('bearer ')) return null
  const token = header.slice(7).trim()
  const level = securityLevel()

  const payload = jwt.decode(token)
  if (!payload || payload.sub === undefined) return null

  if (level === 'low') {
    // Decoded, not verified: the claims are whatever the client says.
  } else {
    if (!jwt.verifySignature(token, serverSecret())) return null
  }

  if (level === 'impossible') {
    if (!payload.jti || !payload.exp || payload.exp * 1000 < Date.now()) return null
  }

  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(payload.sub))
  if (!row) return null

  // The token was accepted and the server never issued it: no jti.
  if (!payload.jti) solve('jwt-not-verified', `level=${level} sub=${payload.sub} role=${payload.role}`)

  if (level === 'low' || level === 'medium') {
    // The SPA keeps the role in the token, so we trust that claim.
    return { ...row, role: payload.role ?? row.role, clearance: payload.clearance ?? row.clearance }
  }

  return row
}

export const requireAuth = (req, res, next) => {
  const user = currentUser(req)
  if (!user) return res.status(401).json({ error: 'Authentication required' })
  req.user = user
  next()
}
