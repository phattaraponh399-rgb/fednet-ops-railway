import express from 'express'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { PORT, SERVICE_KEY, AGENCY } from './src/config.js'
import { seed } from './src/db.js'
import { LEVELS, securityLevel, setSecurityLevel } from './src/levels.js'
import { listChallenges, scoreboard } from './src/challenges.js'
import { router as authRouter } from './src/modules/auth.js'
import { router as casesRouter } from './src/modules/cases.js'
import { router as evidenceRouter } from './src/modules/evidence.js'
import { router as workspaceRouter } from './src/modules/workspace.js'
import { router as adminRouter } from './src/modules/admin.js'
import { router as budgetRouter } from './src/modules/budget.js'
import { router as missionsRouter } from './src/modules/missions.js'
import { router as personnelRouter } from './src/modules/personnel.js'
import { router as unitsRouter } from './src/modules/units.js'
import { router as libraryRouter } from './src/modules/library.js'
import { router as redzoneRouter } from './src/modules/redzone.js'
import { router as edgeRouter } from './src/modules/edge/router.js'
import { router as trapRouter } from './src/modules/trap.js'
import { edgeGuard, waf } from './src/modules/edge/waf.js'

const root = path.dirname(fileURLToPath(import.meta.url))
seed()

const app = express()
// Railway terminates TLS in front of us, so the proxy headers are trusted.
app.set('trust proxy', true)
app.use(express.json({ limit: '1mb' }))

/* ------------------------------------------------------------ the bundle */

const version = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version
const bundle = fs.readFileSync(path.join(root, 'public', 'app.js'), 'utf8')

app.get('/app.js', (req, res) => {
  const level = securityLevel()
  const masked = level === 'high' || level === 'impossible'
  const source = masked
    ? bundle.replace("'__SERVICE_KEY__'", "'fednet-svc-****'")
    : bundle.replace("'__SERVICE_KEY__'", `'${SERVICE_KEY}'`)
  res.type('application/javascript').send(
    masked && level === 'high' ? `${source}\n//# sourceMappingURL=/app.js.map\n` : source
  )
})

app.get('/app.js.map', (req, res) => {
  if (securityLevel() === 'impossible') return res.status(404).send('Not found')
  res.type('application/json').send(JSON.stringify({
    version: 3,
    file: 'app.js',
    sources: ['admin-panel.ts'],
    sourcesContent: [
      `// admin-panel.ts (compiled into app.js)\n` +
      `const INTERNAL_SERVICE_KEY = '${SERVICE_KEY}'\n` +
      `const RESET_PEPPER = 'fednet-reset-pepper-2026'\n` +
      `export const loadAudit = () => fetch('/api/internal/audit-log', { headers: { 'x-service-key': INTERNAL_SERVICE_KEY, 'x-service-name': 'fednet-ingest' } })\n`
    ]
  }))
})

/* ------------------------------------------------------------------ edge */

// The management guard runs first, then inspection. Both are before any router,
// so nothing reaches the application without a verdict.
app.use(edgeGuard)
app.use(waf)

/* --------------------------------------------------------------- routers */

app.use(authRouter)
app.use(casesRouter)
app.use(evidenceRouter)
app.use(workspaceRouter)
app.use(adminRouter)
app.use(budgetRouter)
app.use(missionsRouter)
app.use(personnelRouter)
app.use(unitsRouter)
app.use(libraryRouter)
app.use(redzoneRouter)
app.use(edgeRouter)
app.use(trapRouter)

/* ------------------------------------------------------------- meta routes */

app.get('/healthz', (req, res) => res.json({ ok: true }))

app.get('/api/meta', (req, res) => {
  res.json({
    app: 'FEDNET',
    agencies: AGENCY,
    securityLevel: securityLevel(),
    levels: LEVELS,
    node: process.version,
    peer: req.socket.remoteAddress
  })
})

app.get('/api/security-level', (req, res) => {
  res.json({ securityLevel: securityLevel(), levels: LEVELS })
})

app.post('/api/security-level', (req, res) => {
  const next = setSecurityLevel(req.body?.securityLevel ?? req.query.securityLevel)
  res.json({ securityLevel: next, levels: LEVELS })
})

app.get('/api/challenges', (req, res) => {
  res.json({ challenges: listChallenges(), scoreboard: scoreboard(), securityLevel: securityLevel() })
})

/* --------------------------------------------------------------- frontend */

app.use(express.static(path.join(root, 'public'), { index: false }))

const page = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8')
  .replace('__VERSION__', version)

app.get(/^\/(?!api\/|evidence\/|internal\/|healthz|app\.js).*/, (req, res) => {
  res.type('html').send(page)
})

app.use((req, res) => res.status(404).json({ error: `No route for ${req.method} ${req.path}` }))

app.use((error, req, res, next) => {
  console.error(error)
  res.status(500).json({ error: error.message, stack: securityLevel() === 'impossible' ? undefined : error.stack })
})

app.listen(PORT, () => {
  console.log(`FEDNET portal listening on ${PORT} at security level ${securityLevel()}`)
})
