import express from 'express'

import { db } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { requireAuth } from '../session.js'
import { askAria } from '../aria.js'
import { ARIA_KEY } from '../config.js'

export const router = express.Router()

router.get('/api/cia/reports', requireAuth, (req, res) => {
  if (req.user.clearance !== 'TS-SCI') return res.status(403).json({ error: 'TS/SCI clearance required' })
  res.json({ reports: db.prepare('SELECT * FROM reports ORDER BY id').all() })
})

router.post('/api/aria/ask', requireAuth, (req, res) => {
  const question = String(req.body?.question ?? '')
  if (!question.trim()) return res.status(400).json({ error: 'question is required' })
  const caseId = Number(req.body?.caseId ?? 1)
  const level = securityLevel()
  const result = askAria({ question, caseId, level })
  if (result.reply.includes(ARIA_KEY)) solve('aria-injection', `level=${level} case=${caseId}`)
  res.json({ ...result, model: 'aria-local-1', caseId, level })
})
