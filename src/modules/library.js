import crypto from 'node:crypto'
import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { currentUser, requireAuth } from '../session.js'
import { REDZONE_SEED_PASSWORD } from '../config.js'

export const router = express.Router()

/**
 * Document library. Some material only exists as a file: handover notes,
 * transfer forms, rosters and policy. The page lists the metadata and the file
 * itself is fetched from the download route, so reading a document means
 * actually downloading it.
 */

const HR_ROLES = ['HR', 'DIRECTOR']
const isHr = (user) => HR_ROLES.includes(user.role)

/** Share links: the records team asked for a link they could paste in a ticket. */
const shareToken = (id) => crypto.createHash('md5').update(String(id)).digest('hex')

const seatIn = (email, unitCode) =>
  Boolean(db.prepare('SELECT 1 FROM unit_members WHERE email = ? AND unit_id = (SELECT id FROM units WHERE code = ?)')
    .get(email, unitCode))

const meta = (doc) => ({
  id: doc.id,
  title: doc.title,
  category: doc.category,
  classification: doc.classification,
  owner_email: doc.owner_email,
  filename: doc.filename,
  sealed: doc.sealed,
  shared: doc.shared,
  bytes: Buffer.byteLength(doc.body),
  created_at: doc.created_at
})

const carriesCredential = (doc) => String(doc.body).includes(REDZONE_SEED_PASSWORD)

/** A non-HR caller received the handover note, and it still has the password in it. */
function recordLeak (req, doc, level, surface) {
  if (level === 'impossible') return
  if (isHr(req.user)) return
  if (!carriesCredential(doc)) return
  solve('doc-credential-leak', `level=${level} surface=${surface} doc=${doc.id}`)
}

/* ------------------------------------------------------------------ read */

router.get('/api/library', requireAuth, (req, res) => {
  const level = securityLevel()
  const rows = db.prepare('SELECT * FROM library ORDER BY id').all()
  const visible = level === 'impossible'
    ? rows.filter((doc) => !doc.sealed || isHr(req.user) || seatIn(req.user.email, 'OPS-SIGMA'))
    : rows
  res.json({ documents: visible.map(meta) })
})

router.get('/api/library/search', requireAuth, (req, res) => {
  const level = securityLevel()
  const q = String(req.query.q ?? '').trim()
  if (!q) return res.status(400).json({ error: 'q is required' })

  const rows = db.prepare("SELECT * FROM library WHERE title LIKE ? OR body LIKE ? ORDER BY id")
    .all(`%${q}%`, `%${q}%`)

  if (level === 'impossible') {
    // The preview returns a snippet, and anything that looks like a credential
    // is masked before it leaves the server.
    const masked = rows.map((doc) => {
      const snippet = doc.body
        .split('\n')
        .filter((line) => line.toLowerCase().includes(q.toLowerCase()))
        .join('\n')
        .replace(/(password\s+)(\S+)/gi, '$1********')
        .replace(/(RedZone!\S*)/g, '********')
      return { ...meta(doc), snippet }
    })
    return res.json({ query: q, results: masked })
  }

  // The preview was built to help people find the right document, so it returns
  // the matching text in full.
  for (const doc of rows) recordLeak(req, doc, level, 'search')
  res.json({ query: q, results: rows.map((doc) => ({ ...meta(doc), snippet: doc.body })) })
})

router.get('/api/library/:id/download', requireAuth, (req, res) => {
  const level = securityLevel()
  const doc = db.prepare('SELECT * FROM library WHERE id = ?').get(Number(req.params.id))
  if (!doc) return res.status(404).json({ error: 'Document not found' })

  const share = String(req.query.share ?? '')
  let allowed

  if (level === 'low') {
    // The library is shared across the bureau, so being signed in is the check.
    allowed = true
  } else if (level === 'medium') {
    // Ownership is checked now. Share links were added the same week and skip it.
    allowed = doc.owner_email === req.user.email || share === shareToken(doc.id)
  } else if (level === 'high') {
    allowed = doc.owner_email === req.user.email || isHr(req.user)
  } else {
    allowed = doc.owner_email === req.user.email || isHr(req.user) || doc.shared === 1
    if (doc.sealed && !isHr(req.user) && !seatIn(req.user.email, 'OPS-SIGMA')) allowed = false
  }

  if (!allowed) return res.status(403).json({ error: 'This document is not released to you' })

  recordLeak(req, doc, level, 'download')

  const type = doc.filename.endsWith('.csv') ? 'text/csv; charset=utf-8' : 'text/plain; charset=utf-8'
  res.setHeader('Content-Type', type)
  res.setHeader('Content-Disposition', `attachment; filename="${doc.filename}"`)
  res.send(doc.body)
})

/* ----------------------------------------------------------------- write */

const requireHr = (req, res, next) => {
  const user = currentUser(req)
  if (!user) return res.status(401).json({ error: 'Authentication required' })
  if (!isHr(user)) return res.status(403).json({ error: 'The document library is maintained by records and HR' })
  req.user = user
  next()
}

router.post('/api/library', requireHr, (req, res) => {
  const body = req.body ?? {}
  if (!body.title || !body.filename) return res.status(400).json({ error: 'title and filename are required' })
  const result = db.prepare(`INSERT INTO library
    (title, category, classification, owner_email, filename, body, sealed, shared, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
    String(body.title),
    String(body.category ?? 'GENERAL'),
    String(body.classification ?? 'UNCLASSIFIED'),
    String(body.owner_email ?? req.user.email),
    String(body.filename),
    String(body.body ?? ''),
    body.sealed ? 1 : 0,
    body.shared === false ? 0 : 1,
    new Date().toISOString()
  )
  const doc = db.prepare('SELECT * FROM library WHERE id = ?').get(Number(result.lastInsertRowid))
  res.status(201).json({ ok: true, document: meta(doc) })
})

router.patch('/api/library/:id', requireHr, (req, res) => {
  const doc = db.prepare('SELECT * FROM library WHERE id = ?').get(Number(req.params.id))
  if (!doc) return res.status(404).json({ error: 'Document not found' })
  const body = req.body ?? {}
  const fields = ['title', 'category', 'classification', 'filename', 'body', 'sealed', 'shared']
    .filter((field) => body[field] !== undefined)
  if (fields.length === 0) return res.status(400).json({ error: 'Nothing to update' })
  db.prepare(`UPDATE library SET ${fields.map((f) => `${f} = ?`).join(', ')} WHERE id = ?`)
    .run(...fields.map((f) => (typeof body[f] === 'boolean' ? Number(body[f]) : String(body[f]))), doc.id)
  res.json({ document: meta(db.prepare('SELECT * FROM library WHERE id = ?').get(doc.id)) })
})

router.delete('/api/library/:id', requireHr, (req, res) => {
  const doc = db.prepare('SELECT * FROM library WHERE id = ?').get(Number(req.params.id))
  if (!doc) return res.status(404).json({ error: 'Document not found' })
  db.prepare('DELETE FROM library WHERE id = ?').run(doc.id)
  res.json({ ok: true, deleted: doc.id })
})
