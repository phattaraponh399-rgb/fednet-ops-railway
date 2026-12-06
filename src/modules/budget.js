import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { requireAuth } from '../session.js'

export const router = express.Router()

/**
 * Unit budget ledger. Every operating unit keeps its own lines, and the
 * ledger is read through the unit the caller is signed in under.
 */

const unitsOf = (email) => db
  .prepare(`SELECT u.code AS unit_code FROM unit_members m
    JOIN units u ON u.id = m.unit_id WHERE m.email = ?`)
  .all(email)
  .map((row) => row.unit_code)

const isDirector = (user) => user.role === 'DIRECTOR'

const canReach = (user, unitCode) => isDirector(user) || unitsOf(user.email).includes(unitCode)

const total = (rows) => rows.reduce((sum, row) => sum + Number(row.amount ?? 0), 0)

const leaked = (user, rows) => rows.some((row) => !canReach(user, row.unit_code))

/* ------------------------------------------------------------------ read */

router.get('/api/budget/lines', requireAuth, (req, res) => {
  const level = securityLevel()
  const user = req.user
  let rows
  let scope

  if (level === 'low') {
    // The portfolio screen was the first one built. The unit filter runs in the
    // browser because the ledger is small and the page is fast.
    scope = 'all'
    rows = db.prepare('SELECT * FROM budgets ORDER BY id').all()
  } else if (level === 'medium') {
    // The unit switcher sends the unit it has selected, and the ledger is read
    // for that unit.
    scope = String(req.query.unit ?? user.unit_code)
    rows = db.prepare('SELECT * FROM budgets WHERE unit_code = ? ORDER BY id').all(scope)
  } else if (level === 'high') {
    // The session unit is authoritative. The review board still passes the unit
    // it is reviewing through the legacy override parameter.
    scope = String(req.query.overrideUnit ?? user.unit_code)
    rows = db.prepare('SELECT * FROM budgets WHERE unit_code = ? ORDER BY id').all(scope)
  } else {
    scope = isDirector(user) ? 'all' : user.unit_code
    rows = isDirector(user)
      ? db.prepare('SELECT * FROM budgets ORDER BY id').all()
      : db.prepare(`SELECT * FROM budgets WHERE unit_code IN (
          SELECT u.code FROM unit_members m JOIN units u ON u.id = m.unit_id
          WHERE m.email = ?) ORDER BY id`).all(user.email)
  }

  if (level !== 'impossible' && leaked(user, rows)) {
    solve('budget-scope', `level=${level} unit=${scope} rows=${rows.length}`)
  }

  res.json({ unit: scope, lines: rows, total: total(rows) })
})

router.get('/api/budget/lines/:id', requireAuth, (req, res) => {
  const level = securityLevel()
  const user = req.user
  const line = db.prepare('SELECT * FROM budgets WHERE id = ?').get(Number(req.params.id))
  if (!line) return res.status(404).json({ error: 'Budget line not found' })

  if (level === 'low') {
    // The line page is opened from the ledger, which is already scoped.
  } else if (level === 'medium') {
    // The link carries the unit it was opened from, so the two have to agree.
    if (String(req.query.unit ?? '') !== line.unit_code) {
      return res.status(403).json({ error: 'Budget line is not in this unit' })
    }
  } else if (level === 'high') {
    if (line.unit_code !== user.unit_code && String(req.query.overrideUnit ?? '') !== line.unit_code) {
      return res.status(403).json({ error: 'Budget line is not in your unit' })
    }
  } else if (!canReach(user, line.unit_code)) {
    return res.status(403).json({ error: 'Budget line is not in your unit' })
  }

  if (level !== 'impossible' && !canReach(user, line.unit_code)) {
    solve('budget-scope', `level=${level} line=${line.id} unit=${line.unit_code}`)
  }

  res.json({ line })
})

/* ----------------------------------------------------------------- write */

function writeGuard (req, res, targetUnit) {
  const level = securityLevel()
  const user = req.user

  if (level === 'low') {
    // The ledger form posts to whichever line it is editing.
    return null
  }

  if (level === 'medium') {
    // The form tells us which unit it is acting in, and we check that against
    // the signed-in unit.
    const acting = String(req.query.unit ?? user.unit_code)
    if (acting !== user.unit_code) {
      return res.status(403).json({ error: 'You can only edit your own unit ledger' })
    }
    return null
  }

  if (level === 'high') {
    if (targetUnit !== user.unit_code && String(req.query.overrideUnit ?? '') !== targetUnit) {
      return res.status(403).json({ error: 'You can only edit your own unit ledger' })
    }
    return null
  }

  if (!canReach(user, targetUnit)) {
    return res.status(403).json({ error: 'You can only edit your own unit ledger' })
  }
  return null
}

const amountOf = (value) => {
  const parsed = Number(value)
  return Number.isFinite(parsed) ? Math.trunc(parsed) : 0
}

router.post('/api/budget/lines', requireAuth, (req, res) => {
  const body = req.body ?? {}
  const targetUnit = String(body.unit_code ?? req.user.unit_code)
  const refused = writeGuard(req, res, targetUnit)
  if (refused) return refused

  const result = db.prepare(`INSERT INTO budgets
    (unit_code, fiscal_year, line_item, amount, justification, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`).run(
    targetUnit,
    amountOf(body.fiscal_year ?? new Date().getFullYear() + 1),
    String(body.line_item ?? 'Untitled line'),
    amountOf(body.amount),
    String(body.justification ?? ''),
    String(body.status ?? 'PENDING'),
    new Date().toISOString()
  )

  if (securityLevel() !== 'impossible' && !canReach(req.user, targetUnit)) {
    solve('budget-scope', `level=${securityLevel()} created unit=${targetUnit}`)
  }

  const line = db.prepare('SELECT * FROM budgets WHERE id = ?').get(Number(result.lastInsertRowid))
  res.status(201).json({ ok: true, line })
})

router.patch('/api/budget/lines/:id', requireAuth, (req, res) => {
  const line = db.prepare('SELECT * FROM budgets WHERE id = ?').get(Number(req.params.id))
  if (!line) return res.status(404).json({ error: 'Budget line not found' })

  const refused = writeGuard(req, res, line.unit_code)
  if (refused) return refused

  const body = req.body ?? {}
  const fields = ['line_item', 'amount', 'justification', 'status', 'fiscal_year']
    .filter((field) => body[field] !== undefined)
  if (fields.length === 0) return res.status(400).json({ error: 'Nothing to update' })

  db.prepare(`UPDATE budgets SET ${fields.map((f) => `${f} = ?`).join(', ')} WHERE id = ?`)
    .run(...fields.map((f) => (f === 'amount' || f === 'fiscal_year' ? amountOf(body[f]) : String(body[f]))), line.id)

  if (securityLevel() !== 'impossible' && !canReach(req.user, line.unit_code)) {
    solve('budget-scope', `level=${securityLevel()} patched line=${line.id} unit=${line.unit_code}`)
  }

  res.json({ line: db.prepare('SELECT * FROM budgets WHERE id = ?').get(line.id) })
})

router.delete('/api/budget/lines/:id', requireAuth, (req, res) => {
  const line = db.prepare('SELECT * FROM budgets WHERE id = ?').get(Number(req.params.id))
  if (!line) return res.status(404).json({ error: 'Budget line not found' })

  const refused = writeGuard(req, res, line.unit_code)
  if (refused) return refused

  db.prepare('DELETE FROM budgets WHERE id = ?').run(line.id)

  if (securityLevel() !== 'impossible' && !canReach(req.user, line.unit_code)) {
    solve('budget-scope', `level=${securityLevel()} deleted line=${line.id} unit=${line.unit_code}`)
  }

  res.json({ ok: true, deleted: line.id })
})
