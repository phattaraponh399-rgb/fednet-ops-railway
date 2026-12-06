import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { requireAuth } from '../session.js'

export const router = express.Router()

/**
 * Mission planning. An agent drafts a plan, a director approves it, and the
 * sealed annex is released once the plan is approved.
 */

const RANKS = ['UNCLASSIFIED', 'CONFIDENTIAL', 'SECRET', 'TOP SECRET', 'TS-SCI']

const rankOf = (value) => Math.max(0, RANKS.indexOf(String(value ?? '').toUpperCase()))

const clampClassification = (wanted, clearance) => (rankOf(wanted) > rankOf(clearance)
  ? RANKS[rankOf(clearance)]
  : String(wanted ?? 'CONFIDENTIAL').toUpperCase())

/** The planner sends camelCase, the table is snake_case. */
const ALIASES = {
  approvalStatus: 'approval_status',
  approvedBy: 'approved_by',
  ownerEmail: 'owner_email',
  updatedAt: 'updated_at'
}

const WRITABLE = ['code', 'title', 'objective', 'classification', 'approval_status', 'annex']

function normalise (body) {
  const plan = {}
  for (const [key, value] of Object.entries(body ?? {})) {
    const column = ALIASES[key] ?? key
    if (WRITABLE.includes(column)) plan[column] = String(value ?? '')
  }
  return plan
}

const canRead = (mission, user) => mission.owner_email === user.email || user.role === 'DIRECTOR'

/** The status badge renders in caps, so the comparison is case-insensitive. */
const isApproved = (mission) => String(mission.approval_status ?? '').toUpperCase() === 'APPROVED'

const now = () => new Date().toISOString()

const present = (mission) => ({
  ...mission,
  // The annex is sealed until the plan is approved.
  annex: isApproved(mission) ? mission.annex : null
})

/* ------------------------------------------------------------------ read */

router.get('/api/missions', requireAuth, (req, res) => {
  const rows = req.user.role === 'DIRECTOR'
    ? db.prepare('SELECT * FROM missions ORDER BY id').all()
    : db.prepare('SELECT * FROM missions WHERE owner_email = ? ORDER BY id').all(req.user.email)
  res.json({
    missions: rows.map((row) => ({
      id: row.id,
      code: row.code,
      title: row.title,
      classification: row.classification,
      approval_status: row.approval_status,
      approved_by: row.approved_by,
      owner_email: row.owner_email
    }))
  })
})

router.get('/api/missions/:id', requireAuth, (req, res) => {
  const mission = db.prepare('SELECT * FROM missions WHERE id = ?').get(Number(req.params.id))
  if (!mission) return res.status(404).json({ error: 'Mission plan not found' })
  if (!canRead(mission, req.user)) return res.status(403).json({ error: 'Not your mission plan' })

  const level = securityLevel()

  // An approved plan carries the name of the director who approved it.
  if (level !== 'impossible' && isApproved(mission) && !mission.approved_by) {
    solve('mission-self-approval', `level=${level} mission=${mission.id} status=${mission.approval_status}`)
  }

  res.json({ mission: present(mission) })
})

/* ----------------------------------------------------------------- write */

router.post('/api/missions', requireAuth, (req, res) => {
  const level = securityLevel()
  const body = req.body ?? {}
  let plan

  if (level === 'low') {
    // The planner posts the whole plan object back, so we store what we got.
    plan = normalise(body)
  } else if (level === 'medium') {
    // Status is the director's field, so it is dropped before the insert.
    const raw = Object.fromEntries(Object.entries(body).filter(([key]) => key !== 'approval_status'))
    plan = normalise(raw)
  } else if (level === 'high') {
    // Both spellings are normalised now. A plan cannot be created already
    // approved: that is what the approval route is for.
    plan = normalise(body)
    if (plan.approval_status === 'APPROVED') {
      return res.status(400).json({ error: 'A plan is approved through the approval route' })
    }
  } else {
    plan = {
      code: String(body.code ?? `MISSION-${Date.now()}`),
      title: String(body.title ?? 'Untitled plan'),
      objective: String(body.objective ?? ''),
      classification: clampClassification(body.classification ?? 'CONFIDENTIAL', req.user.clearance)
    }
  }

  const result = db.prepare(`INSERT INTO missions
    (code, title, objective, classification, approval_status, approved_by, owner_email, annex, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
    plan.code ?? `MISSION-${Date.now()}`,
    plan.title ?? 'Untitled plan',
    plan.objective ?? '',
    plan.classification ?? 'CONFIDENTIAL',
    plan.approval_status ?? 'DRAFT',
    level === 'impossible' ? null : (plan.approved_by ?? null),
    req.user.email,
    plan.annex ?? null,
    now(),
    now()
  )

  const mission = db.prepare('SELECT * FROM missions WHERE id = ?').get(Number(result.lastInsertRowid))
  res.status(201).json({ ok: true, mission: present(mission) })
})

router.put('/api/missions/:id', requireAuth, (req, res) => {
  const level = securityLevel()
  const mission = db.prepare('SELECT * FROM missions WHERE id = ?').get(Number(req.params.id))
  if (!mission) return res.status(404).json({ error: 'Mission plan not found' })
  if (!canRead(mission, req.user)) return res.status(403).json({ error: 'Not your mission plan' })

  const body = req.body ?? {}
  let plan

  if (level === 'impossible') {
    // Only the plan text is the author's to change; the status moves through
    // the approve route and nothing else.
    plan = {}
    if (body.title !== undefined) plan.title = String(body.title)
    if (body.objective !== undefined) plan.objective = String(body.objective)
    if (body.annex !== undefined) plan.annex = String(body.annex)
    if (body.classification !== undefined) {
      plan.classification = clampClassification(body.classification, req.user.clearance)
    }
  } else if (level === 'medium') {
    const raw = Object.fromEntries(Object.entries(body).filter(([key]) => key !== 'approval_status'))
    plan = normalise(raw)
  } else if (level === 'high') {
    // The autosave writes the plan object back as the planner holds it. A plan
    // cannot be edited into the approved state: that is the approval route.
    plan = normalise(body)
    if (plan.approval_status === 'APPROVED') {
      return res.status(400).json({ error: 'A plan is approved through the approval route' })
    }
  } else {
    // The autosave writes the plan object back as the planner holds it.
    plan = normalise(body)
  }

  const columns = Object.keys(plan)
  if (columns.length === 0) return res.status(400).json({ error: 'Nothing to update' })

  db.prepare(`UPDATE missions SET ${columns.map((c) => `${c} = ?`).join(', ')}, updated_at = ? WHERE id = ?`)
    .run(...columns.map((c) => plan[c]), now(), mission.id)

  const updated = db.prepare('SELECT * FROM missions WHERE id = ?').get(mission.id)
  res.json({ ok: true, mission: present(updated) })
})

router.post('/api/missions/:id/approve', requireAuth, (req, res) => {
  if (req.user.role !== 'DIRECTOR') return res.status(403).json({ error: 'Director approval required' })
  const mission = db.prepare('SELECT * FROM missions WHERE id = ?').get(Number(req.params.id))
  if (!mission) return res.status(404).json({ error: 'Mission plan not found' })
  if (mission.approval_status === 'APPROVED') {
    return res.status(409).json({ error: 'Plan is already approved' })
  }

  db.prepare('UPDATE missions SET approval_status = ?, approved_by = ?, updated_at = ? WHERE id = ?')
    .run('APPROVED', req.user.email, now(), mission.id)
  db.prepare('INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)')
    .run(now(), req.user.email, 'MISSION_APPROVED', `${mission.code} owner=${mission.owner_email}`)

  res.json({ ok: true, mission: present(db.prepare('SELECT * FROM missions WHERE id = ?').get(mission.id)) })
})

router.delete('/api/missions/:id', requireAuth, (req, res) => {
  const mission = db.prepare('SELECT * FROM missions WHERE id = ?').get(Number(req.params.id))
  if (!mission) return res.status(404).json({ error: 'Mission plan not found' })
  if (!canRead(mission, req.user)) return res.status(403).json({ error: 'Not your mission plan' })
  if (mission.approval_status === 'APPROVED' && req.user.role !== 'DIRECTOR') {
    return res.status(409).json({ error: 'An approved plan cannot be withdrawn by its author' })
  }
  db.prepare('DELETE FROM missions WHERE id = ?').run(mission.id)
  res.json({ ok: true, deleted: mission.id })
})
