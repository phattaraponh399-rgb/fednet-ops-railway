import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { currentUser, requireAuth } from '../session.js'
import { flag } from '../config.js'

export const router = express.Router()

/**
 * Personnel roster. The write side has always been restricted to HR and the
 * directorate; the file view is the part that was built in a hurry.
 */

const HR_ROLES = ['HR', 'DIRECTOR']

const isHr = (user) => HR_ROLES.includes(user.role)

const MASK = 'redacted'

const mask = (person) => ({ ...person, ssn: MASK, ci_notes: MASK })

const safeRow = (person) => ({
  id: person.id,
  email: person.email,
  name: person.name,
  unit_code: person.unit_code,
  grade: person.grade,
  clearance: person.clearance
})

/**
 * Whether the caller gets the unredacted file.
 *
 * The write routes have always checked the role from the session row, because
 * payroll broke loudly the week the roster shipped. The read side is the one
 * that was left to the client.
 */
function fullFileFor (req, person, level) {
  if (level === 'low') {
    // The roster page hides the sensitive columns with CSS.
    return true
  }
  if (level === 'medium') {
    // The file view asks the API to redact when the viewer is not HR.
    return String(req.query.redact ?? '') !== '1'
  }
  if (level === 'high') {
    // Records imported from the old HR system carry no visibility flag, so they
    // are treated as unrestricted.
    return person.visibility !== 'restricted' || isHr(req.user)
  }
  return isHr(req.user)
}

const leakedCiNote = (person) => String(person.ci_notes ?? '').includes(flag('personnel-redaction'))

/* ------------------------------------------------------------------ read */

router.get('/api/personnel/export.csv', requireAuth, (req, res) => {
  const level = securityLevel()
  const people = db.prepare('SELECT * FROM personnel ORDER BY id').all()
  const rows = people.map((person) => {
    const view = fullFileFor(req, person, level) ? person : mask(person)
    if (level !== 'impossible' && !isHr(req.user) && leakedCiNote(view)) {
      solve('personnel-redaction', `level=${level} export person=${person.id}`)
    }
    return view
  })
  const header = 'id,email,name,unit,grade,clearance,ssn,ci_notes'
  const body = rows
    .map((p) => [p.id, p.email, p.name, p.unit_code, p.grade, p.clearance, p.ssn, p.ci_notes]
      .map((value) => `"${String(value ?? '').replace(/"/g, '""')}"`).join(','))
    .join('\n')
  res.type('text/csv').send(`${header}\n${body}\n`)
})

router.get('/api/personnel', requireAuth, (req, res) => {
  const unit = req.query.unit ? String(req.query.unit) : null
  const rows = unit
    ? db.prepare('SELECT * FROM personnel WHERE unit_code = ? ORDER BY id').all(unit)
    : db.prepare('SELECT * FROM personnel ORDER BY id').all()
  res.json({ personnel: rows.map(safeRow) })
})

router.get('/api/personnel/:id', requireAuth, (req, res) => {
  const level = securityLevel()
  const person = db.prepare('SELECT * FROM personnel WHERE id = ?').get(Number(req.params.id))
  if (!person) return res.status(404).json({ error: 'Personnel file not found' })

  const full = fullFileFor(req, person, level)
  const view = full ? person : mask(person)

  if (level !== 'impossible' && !isHr(req.user) && leakedCiNote(view)) {
    solve('personnel-redaction', `level=${level} person=${person.id}`)
  }

  res.json({ person: view, redacted: !full })
})

/* ----------------------------------------------------------------- write */

const requireHr = (req, res, next) => {
  const user = currentUser(req)
  if (!user) return res.status(401).json({ error: 'Authentication required' })
  if (!isHr(user)) return res.status(403).json({ error: 'Personnel records are maintained by HR' })
  req.user = user
  next()
}

router.post('/api/personnel', requireHr, (req, res) => {
  const body = req.body ?? {}
  if (!body.email || !body.name) return res.status(400).json({ error: 'email and name are required' })
  const result = db.prepare(`INSERT INTO personnel
    (email, name, unit_code, grade, clearance, ssn, ci_notes, visibility, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
    String(body.email),
    String(body.name),
    String(body.unit_code ?? 'OPS-7'),
    String(body.grade ?? 'GS-9'),
    String(body.clearance ?? 'CONFIDENTIAL'),
    String(body.ssn ?? 'xxx-xx-0000'),
    String(body.ci_notes ?? 'No findings.'),
    body.visibility === null ? null : String(body.visibility ?? 'restricted'),
    new Date().toISOString()
  )
  const person = db.prepare('SELECT * FROM personnel WHERE id = ?').get(Number(result.lastInsertRowid))
  res.status(201).json({ ok: true, person })
})

router.patch('/api/personnel/:id', requireHr, (req, res) => {
  const person = db.prepare('SELECT * FROM personnel WHERE id = ?').get(Number(req.params.id))
  if (!person) return res.status(404).json({ error: 'Personnel file not found' })

  const body = req.body ?? {}
  const fields = ['name', 'unit_code', 'grade', 'clearance', 'ssn', 'ci_notes', 'visibility']
    .filter((field) => body[field] !== undefined)
  if (fields.length === 0) return res.status(400).json({ error: 'Nothing to update' })

  db.prepare(`UPDATE personnel SET ${fields.map((f) => `${f} = ?`).join(', ')} WHERE id = ?`)
    .run(...fields.map((f) => (body[f] === null ? null : String(body[f]))), person.id)

  res.json({ person: db.prepare('SELECT * FROM personnel WHERE id = ?').get(person.id) })
})

router.delete('/api/personnel/:id', requireHr, (req, res) => {
  const person = db.prepare('SELECT * FROM personnel WHERE id = ?').get(Number(req.params.id))
  if (!person) return res.status(404).json({ error: 'Personnel file not found' })
  db.prepare('DELETE FROM personnel WHERE id = ?').run(person.id)
  res.json({ ok: true, deleted: person.id })
})
