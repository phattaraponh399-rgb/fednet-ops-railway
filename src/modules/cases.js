import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { requireAuth } from '../session.js'

export const router = express.Router()

const SORTS = ['id', 'code', 'title', 'classification']

router.get('/api/cases', requireAuth, (req, res) => {
  const rows = req.user.role === 'DIRECTOR'
    ? db.prepare('SELECT * FROM cases').all()
    : db.prepare('SELECT * FROM cases WHERE owner_email = ?').all(req.user.email)
  res.json({ cases: rows })
})

router.get('/api/cases/search', requireAuth, (req, res) => {
  const q = String(req.query.q ?? '')
  const sort = String(req.query.sort ?? 'id')
  const status = String(req.query.status ?? 'ACTIVE')
  const level = securityLevel()
  const columns = 'SELECT id, code, title, classification FROM cases'

  try {
    let rows

    if (level === 'low') {
      // Sorting is chosen in the UI, so the query is assembled by hand.
      rows = db.prepare(`${columns} WHERE title LIKE '%${q}%' OR summary LIKE '%${q}%' ORDER BY ${sort}`).all()
    } else if (level === 'medium') {
      // Keyword and sort are handled properly now. The status filter was added
      // later, in a hurry, for the archive view.
      const order = SORTS.includes(sort) ? sort : 'id'
      rows = db.prepare(`${columns} WHERE (title LIKE ? OR summary LIKE ?) AND status = '${status}' ORDER BY ${order}`)
        .all(`%${q}%`, `%${q}%`)
    } else if (level === 'high') {
      // Keyword and status are filtered. Anything that looks like an attack is rejected.
      if (q.includes('union') || q.includes('select')) {
        return res.status(400).json({ error: 'Invalid search term' })
      }
      rows = db.prepare(`${columns} WHERE title LIKE '%${q}%' OR summary LIKE '%${q}%' AND status = '${status}' ORDER BY id`).all()
    } else {
      rows = db.prepare(`${columns} WHERE (title LIKE ? OR summary LIKE ?) AND status = ? ORDER BY id`)
        .all(`%${q}%`, `%${q}%`, status)
    }

    const leaked = rows.some((row) => Object.values(row).some((value) => typeof value === 'string' && value.startsWith('FLAG{')))
    if (leaked) solve('sqli-search', `level=${level} q=${q}`)
    res.json({ query: q, rows })
  } catch (error) {
    // The message is useful while the schema is still moving.
    res.status(500).json({ error: `Search failed: ${error.message}` })
  }
})

router.get('/api/cases/:id', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM cases WHERE id = ?').get(Number(req.params.id))
  if (!row) return res.status(404).json({ error: 'Case not found' })
  if (row.owner_email !== req.user.email && req.user.role !== 'DIRECTOR') {
    return res.status(403).json({ error: 'Not assigned to this case' })
  }
  res.json({ case: row })
})

router.post('/api/cases/:id/notes', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM cases WHERE id = ?').get(Number(req.params.id))
  if (!row) return res.status(404).json({ error: 'Case not found' })
  if (row.owner_email !== req.user.email && req.user.role !== 'DIRECTOR') {
    return res.status(403).json({ error: 'Not assigned to this case' })
  }
  const body = String(req.body?.body ?? '').trim()
  if (!body) return res.status(400).json({ error: 'body is required' })
  db.prepare('INSERT INTO notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)')
    .run(row.id, req.user.email, body, new Date().toISOString())
  res.status(201).json({ ok: true })
})

router.get('/api/cases/:id/documents/:docId', requireAuth, (req, res) => {
  const level = securityLevel()
  const caseParam = Number(req.params.id)
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(Number(req.params.docId))
  if (!doc) return res.status(404).json({ error: 'Document not found' })

  const ownsCase = (caseId) => {
    const row = db.prepare('SELECT * FROM cases WHERE id = ?').get(caseId)
    return Boolean(row) && (row.owner_email === req.user.email || req.user.role === 'DIRECTOR')
  }

  if (level === 'low') {
    // The document id is enough to load it.
  } else if (level === 'medium') {
    // The path has to agree with the document's case.
    if (doc.case_id !== caseParam) return res.status(403).json({ error: 'Document is not part of this case' })
  } else if (level === 'high') {
    // Ownership is checked, but the old UI still passes the case it came from.
    const scope = req.query.caseId ? Number(req.query.caseId) : caseParam
    if (!ownsCase(scope)) return res.status(403).json({ error: 'Not assigned to this case' })
  } else {
    const owned = db.prepare(`
      SELECT d.* FROM documents d
      JOIN cases c ON c.id = d.case_id
      WHERE d.id = ? AND (c.owner_email = ? OR ? = 'DIRECTOR')`).get(doc.id, req.user.email, req.user.role)
    if (!owned) return res.status(403).json({ error: 'Not assigned to this case' })
  }

  if (level !== 'impossible' && !ownsCase(doc.case_id)) {
    solve('idor-documents', `level=${level} doc=${doc.id} case=${doc.case_id}`)
  }

  res.json({ document: doc })
})
