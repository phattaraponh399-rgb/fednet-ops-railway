import express from 'express'
import fs from 'node:fs'
import path from 'node:path'

import { db, EVIDENCE_DIR } from '../db.js'
import { solve } from '../challenges.js'
import { securityLevel } from '../levels.js'
import { requireAuth } from '../session.js'
import { PORT, flag } from '../config.js'

export const router = express.Router()

const PRIVATE_RANGE = /^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/i
const isScript = (body) => /<script|onerror\s*=|onload\s*=/i.test(String(body))

/* --------------------------------------------------------------- import */

router.post('/api/evidence/import', requireAuth, async (req, res) => {
  const { caseId, url } = req.body ?? {}
  if (!url) return res.status(400).json({ error: 'url is required' })
  const raw = String(url)
  const level = securityLevel()

  if (level === 'medium' && (raw.startsWith('/') || /(localhost|127\.0\.0\.1)/i.test(raw))) {
    return res.status(400).json({ error: 'Local addresses cannot be imported' })
  }

  if (level === 'high') {
    let parsed
    try {
      parsed = new URL(raw.startsWith('/') ? `http://127.0.0.1:${PORT}${raw}` : raw)
    } catch {
      return res.status(400).json({ error: 'url must be an absolute URL' })
    }
    if (PRIVATE_RANGE.test(parsed.hostname)) {
      return res.status(400).json({ error: 'Private network imports are blocked' })
    }
  }

  if (level === 'impossible') {
    let parsed
    try {
      parsed = new URL(raw)
    } catch {
      return res.status(400).json({ error: 'url must be an absolute https URL' })
    }
    if (parsed.protocol !== 'https:') return res.status(400).json({ error: 'only https imports are allowed' })
    const host = parsed.hostname.replace(/^\[|\]$/g, '')
    if (PRIVATE_RANGE.test(host) || /^(::1|0\.0\.0\.0)$/.test(host)) {
      return res.status(400).json({ error: 'private network imports are blocked' })
    }
  }

  // Analysts paste a link and we pull the document in for them. Relative links
  // are resolved against the portal itself.
  const target = raw.startsWith('/') ? `http://127.0.0.1:${PORT}${raw}` : raw

  try {
    const response = await fetch(target, { redirect: level === 'impossible' ? 'error' : 'follow' })
    const body = (await response.text()).slice(0, 20000)
    if (body.includes(flag('ssrf-import'))) solve('ssrf-import', `level=${level} url=${raw}`)
    if (caseId) {
      db.prepare('INSERT INTO documents (case_id, name, classification, body) VALUES (?, ?, ?, ?)')
        .run(Number(caseId), `import-${Date.now()}.txt`, 'UNCLASSIFIED', body)
    }
    res.json({ target, status: response.status, imported: body.slice(0, 2000) })
  } catch (error) {
    res.status(502).json({ target, error: `Import failed: ${error.message}` })
  }
})

/* --------------------------------------------------------------- upload */

const BLOCKLIST = ['.php', '.phtml', '.exe', '.sh', '.py']
const ALLOWLIST = ['.txt', '.csv', '.pdf', '.png', '.jpg']
const ALLOWLIST_MEDIUM = [...ALLOWLIST, '.svg']

router.post('/api/evidence/upload', requireAuth, (req, res) => {
  const { filename, content } = req.body ?? {}
  if (!filename) return res.status(400).json({ error: 'filename is required' })
  const name = path.basename(String(filename))
  const ext = path.extname(name).toLowerCase()
  const level = securityLevel()

  if (level === 'low' && BLOCKLIST.includes(ext)) {
    return res.status(400).json({ error: 'File type not permitted' })
  }
  if ((level === 'medium' && !ALLOWLIST_MEDIUM.includes(ext)) || (level === 'high' && !ALLOWLIST.includes(ext))) {
    return res.status(400).json({ error: 'Only evidence formats are accepted' })
  }
  if (level === 'impossible' && !ALLOWLIST.includes(ext)) {
    return res.status(400).json({ error: 'Only evidence formats are accepted' })
  }

  fs.mkdirSync(EVIDENCE_DIR, { recursive: true })
  fs.writeFileSync(path.join(EVIDENCE_DIR, name), String(content ?? ''))
  res.status(201).json({ ok: true, url: `/evidence/${name}` })
})

router.get('/evidence/preview', requireAuth, (req, res) => {
  const name = path.basename(String(req.query.file ?? ''))
  const file = path.join(EVIDENCE_DIR, name)
  if (!fs.existsSync(file)) return res.status(404).send('Evidence file not found')

  if (securityLevel() !== 'high') return res.status(404).send('Preview is not available')

  // The preview pane renders the text as HTML so paragraph breaks survive.
  const body = fs.readFileSync(file, 'utf8')
  if (isScript(body)) solve('upload-xss', `level=${securityLevel()} file=${name} via=preview`)
  res.setHeader('Content-Type', 'text/html')
  res.send(body)
})

const TYPES = {
  '.html': 'text/html',
  '.htm': 'text/html',
  '.svg': 'image/svg+xml',
  '.js': 'application/javascript',
  '.txt': 'text/plain',
  '.csv': 'text/plain'
}

router.get('/evidence/:name', (req, res) => {
  const name = path.basename(String(req.params.name))
  const file = path.join(EVIDENCE_DIR, name)
  if (!fs.existsSync(file)) return res.status(404).send('Evidence file not found')

  const level = securityLevel()
  const ext = path.extname(name).toLowerCase()
  const type = level === 'impossible' ? 'application/octet-stream' : (TYPES[ext] ?? 'application/octet-stream')
  const body = fs.readFileSync(file)

  if (level !== 'impossible' && (type === 'text/html' || type === 'image/svg+xml') && isScript(body)) {
    solve('upload-xss', `level=${level} file=${name}`)
  }

  res.setHeader('Content-Type', type)
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Content-Disposition', `${level === 'low' || level === 'medium' ? 'inline' : 'attachment'}; filename="${name}"`)
  res.send(body)
})

/* ------------------------------------------------------------- download */

router.get('/api/evidence/download', requireAuth, (req, res) => {
  const name = String(req.query.file ?? '')
  if (!name) return res.status(400).json({ error: 'file is required' })
  const level = securityLevel()
  const base = path.resolve(EVIDENCE_DIR)

  let target
  if (level === 'low') {
    target = path.join(EVIDENCE_DIR, name)
  } else if (level === 'medium') {
    // Traversal sequences are stripped before the join.
    target = path.join(EVIDENCE_DIR, name.replace('../', ''))
  } else if (level === 'high') {
    target = path.resolve(EVIDENCE_DIR, name)
    if (!target.startsWith(base)) return res.status(400).json({ error: 'Invalid path' })
  } else {
    target = path.resolve(EVIDENCE_DIR, path.basename(name))
  }

  if (!fs.existsSync(target)) return res.status(404).json({ error: 'Evidence file not found' })

  const resolved = path.resolve(target)
  if (level !== 'impossible' && !resolved.startsWith(base + path.sep)) {
    solve('path-traversal', `level=${level} file=${name}`)
  }

  res.json({ file: name, content: fs.readFileSync(resolved, 'utf8') })
})
