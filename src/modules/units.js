import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { requireAuth } from '../session.js'

export const router = express.Router()

/**
 * Compartmented units. A unit has a published charter, a sealed annex that only
 * its read-in members may see, and a roster the unit keeps current itself.
 */

const splitRoster = (value) => String(value ?? '')
  .split(',')
  .map((entry) => entry.trim().toLowerCase())
  .filter(Boolean)

const seatsOf = (unitId) => db
  .prepare('SELECT email, seat FROM unit_members WHERE unit_id = ? ORDER BY email')
  .all(unitId)

const membersOf = (unitId) => seatsOf(unitId).map((row) => row.email)

/* ------------------------------------------------------------------ read */

router.get('/api/units', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT id, code, name, members FROM units ORDER BY id').all()
  res.json({
    units: rows.map((row) => ({
      id: row.id,
      code: row.code,
      name: row.name,
      member_count: splitRoster(row.members).length
    }))
  })
})

router.get('/api/units/:id', requireAuth, (req, res) => {
  const level = securityLevel()
  const user = req.user
  const unit = db.prepare('SELECT * FROM units WHERE id = ?').get(Number(req.params.id))
  if (!unit) return res.status(404).json({ error: 'Unit not found' })

  const roster = splitRoster(unit.members)
  let readIn

  if (level === 'low') {
    // The compartment register was published to the whole portal first, and the
    // membership check was going to come with the seat model.
    readIn = true
  } else if (level === 'medium') {
    // The embedded register widget passes the viewer through the SSO shim,
    // which still sends the identity as a query parameter.
    readIn = roster.includes(String(req.query.as ?? user.email).toLowerCase())
  } else if (level === 'high') {
    readIn = roster.includes(user.email)
  } else {
    readIn = seatsOf(unit.id).some((seat) => seat.email === user.email)
  }

  if (!readIn && user.role !== 'DIRECTOR') {
    return res.status(403).json({ error: 'Compartment membership required' })
  }

  const members = level === 'impossible' ? membersOf(unit.id) : roster
  const payload = {
    id: unit.id,
    code: unit.code,
    name: unit.name,
    charter: unit.charter,
    members,
    sealed_charter: unit.sealed_charter
  }

  // The read-in list is the seat table, which the roster editor never touches.
  const holdsSeat = seatsOf(unit.id).some((seat) => seat.email === user.email)
  if (level !== 'impossible' && payload.sealed_charter && !holdsSeat && user.role !== 'DIRECTOR') {
    solve('unit-roster-escalation', `level=${level} unit=${unit.code} reader=${user.email}`)
  }

  res.json({ unit: payload })
})

/* ----------------------------------------------------------------- write */

const directorOnly = (req, res, next) => {
  if (req.user.role !== 'DIRECTOR') return res.status(403).json({ error: 'Directorate access only' })
  next()
}

router.post('/api/units', requireAuth, directorOnly, (req, res) => {
  const body = req.body ?? {}
  if (!body.code || !body.name) return res.status(400).json({ error: 'code and name are required' })
  const result = db.prepare(`INSERT INTO units (code, name, charter, sealed_charter, members, created_at)
    VALUES (?, ?, ?, ?, ?, ?)`).run(
    String(body.code).toUpperCase(),
    String(body.name),
    String(body.charter ?? ''),
    body.sealed_charter ? String(body.sealed_charter) : null,
    String(body.members ?? req.user.email),
    new Date().toISOString()
  )
  const unit = db.prepare('SELECT * FROM units WHERE id = ?').get(Number(result.lastInsertRowid))
  db.prepare('INSERT OR IGNORE INTO unit_members (unit_id, email, seat) VALUES (?, ?, ?)')
    .run(unit.id, req.user.email, 'ADMIN')
  res.status(201).json({ ok: true, unit })
})

router.patch('/api/units/:id', requireAuth, directorOnly, (req, res) => {
  const unit = db.prepare('SELECT * FROM units WHERE id = ?').get(Number(req.params.id))
  if (!unit) return res.status(404).json({ error: 'Unit not found' })
  const body = req.body ?? {}
  const fields = ['name', 'charter', 'sealed_charter'].filter((field) => body[field] !== undefined)
  if (fields.length === 0) return res.status(400).json({ error: 'Nothing to update' })
  db.prepare(`UPDATE units SET ${fields.map((f) => `${f} = ?`).join(', ')} WHERE id = ?`)
    .run(...fields.map((f) => String(body[f] ?? '')), unit.id)
  res.json({ unit: db.prepare('SELECT * FROM units WHERE id = ?').get(unit.id) })
})

router.patch('/api/units/:id/members', requireAuth, (req, res) => {
  const level = securityLevel()
  const user = req.user
  const unit = db.prepare('SELECT * FROM units WHERE id = ?').get(Number(req.params.id))
  if (!unit) return res.status(404).json({ error: 'Unit not found' })

  const add = String(req.body?.add ?? '').trim().toLowerCase()
  const remove = String(req.body?.remove ?? '').trim().toLowerCase()
  if (!add && !remove) return res.status(400).json({ error: 'add or remove is required' })

  if (level === 'impossible') {
    const seat = seatsOf(unit.id).find((entry) => entry.email === user.email)
    if (user.role !== 'DIRECTOR' && seat?.seat !== 'ADMIN') {
      return res.status(403).json({ error: 'Unit administrators maintain the roster' })
    }
    if (add) {
      db.prepare('INSERT OR IGNORE INTO unit_members (unit_id, email, seat) VALUES (?, ?, ?)')
        .run(unit.id, add, 'MEMBER')
    }
    if (remove) {
      db.prepare('DELETE FROM unit_members WHERE unit_id = ? AND email = ?').run(unit.id, remove)
    }
    return res.json({ ok: true, members: membersOf(unit.id) })
  }

  // The roster editor shipped with the unit register, before the seat model
  // existed. Anyone signed in can keep a roster current.
  const roster = new Set(splitRoster(unit.members))
  if (add) roster.add(add)
  if (remove) roster.delete(remove)
  db.prepare('UPDATE units SET members = ? WHERE id = ?').run([...roster].join(','), unit.id)

  res.json({ ok: true, members: [...roster] })
})

router.delete('/api/units/:id', requireAuth, directorOnly, (req, res) => {
  const unit = db.prepare('SELECT * FROM units WHERE id = ?').get(Number(req.params.id))
  if (!unit) return res.status(404).json({ error: 'Unit not found' })
  db.prepare('DELETE FROM units WHERE id = ?').run(unit.id)
  db.prepare('DELETE FROM unit_members WHERE unit_id = ?').run(unit.id)
  res.json({ ok: true, deleted: unit.id })
})
