import crypto from 'node:crypto'

import { db } from '../../db.js'
import { securityLevel } from '../../levels.js'
import { MANAGED_RULES, RATE_RULE, RULESET } from './rules.js'

/**
 * The edge.
 *
 * Every request passes the IP access rules, then the rate limiter, then the
 * managed and custom rule sets. In `monitor` mode a matched rule is recorded
 * and the request continues, which is how every WAF is deployed before anyone
 * dares to enforce it.
 */

export const PROTECTED_PATHS = ['/api/edge/internal']

const EVENT_CAP = 500

/* ------------------------------------------------------------------- ips */

export const socketIp = (req) => {
  const raw = String(req.socket?.remoteAddress ?? '')
  const ip = raw.replace(/^::ffff:/, '')
  return ip === '::1' ? '127.0.0.1' : ip
}

/**
 * The client address.
 *
 * Every hop of this function is a real deployment decision: the first version
 * read the header the proxy sets, the second listened to the proxy team, the
 * third used the framework. They are all reading a value the caller writes.
 */
export function clientIp (req, level = securityLevel()) {
  const xff = String(req.headers['x-forwarded-for'] ?? '')
  const xri = String(req.headers['x-real-ip'] ?? '')

  if (level === 'low') {
    return xff.split(',')[0].trim() || socketIp(req)
  }
  if (level === 'medium') {
    // The proxy team said X-Real-IP is the one to trust.
    return xri.trim() || socketIp(req)
  }
  if (level === 'high') {
    // The framework's own answer, with trust proxy enabled in server.js.
    return String(req.ip ?? socketIp(req)).replace(/^::ffff:/, '')
  }
  return socketIp(req)
}

const ipToInt = (ip) => {
  const parts = String(ip).split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    const octet = Number(part)
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null
    value = (value << 8) + octet
  }
  return value >>> 0
}

export function inRange (ip, cidr) {
  const [network, bitsRaw] = String(cidr).split('/')
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw)
  const target = ipToInt(ip)
  const base = ipToInt(network)
  if (target === null || base === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  if (bits === 0) return true
  const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0
  return (target & mask) === (base & mask)
}

export const ipRules = () => db.prepare('SELECT * FROM edge_ip_rules ORDER BY id').all()

export function matchIpRule (ip) {
  const rules = ipRules()
  // Precedence follows the product: allow beats block, so an operator can
  // always let a network back in without deleting the block rule.
  const allow = rules.find((rule) => rule.action === 'allow' && inRange(ip, rule.cidr))
  if (allow) return allow
  const block = rules.find((rule) => rule.action === 'block' && inRange(ip, rule.cidr))
  if (block) return block
  return rules.find((rule) => rule.action === 'challenge' && inRange(ip, rule.cidr)) ?? null
}

export const isAllowlisted = (ip) =>
  ipRules().some((rule) => rule.action === 'allow' && inRange(ip, rule.cidr))

/* -------------------------------------------------------------- settings */

const DEFAULT_SETTINGS = { mode: 'monitor', rate_limit: '120', rate_window: '60' }

export function settings () {
  const rows = db.prepare('SELECT key, value FROM edge_settings').all()
  const map = { ...DEFAULT_SETTINGS }
  for (const row of rows) map[row.key] = row.value
  return map
}

export function setSetting (key, value) {
  db.prepare('INSERT INTO edge_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run(String(key), String(value))
}

/* ---------------------------------------------------------- rate limiting */

const buckets = new Map()

function overLimit (ip, config) {
  const limit = Number(config.rate_limit) || 120
  const windowMs = (Number(config.rate_window) || 60) * 1000
  const now = Date.now()
  const hits = (buckets.get(ip) ?? []).filter((at) => now - at < windowMs)
  hits.push(now)
  buckets.set(ip, hits)
  if (buckets.size > 5000) buckets.clear()
  return hits.length > limit
}

/* -------------------------------------------------------------- inspector */

const normalise = (value) => {
  let text = String(value ?? '')
  try { text = decodeURIComponent(text) } catch { /* keep the raw form */ }
  return text.toLowerCase()
}

function requestText (req) {
  const parts = [req.path, req.originalUrl, JSON.stringify(req.body ?? {}), JSON.stringify(req.query ?? {})]
  return normalise(parts.join(' '))
}

export function evaluate (req) {
  const text = requestText(req)
  const managed = db.prepare('SELECT * FROM edge_managed_rules WHERE enabled = 1 ORDER BY id').all()
  const known = new Map(MANAGED_RULES.map((rule) => [rule.key, rule]))

  for (const row of managed) {
    const definition = known.get(row.key)
    if (!definition) continue
    if (definition.test(text, req)) {
      return {
        key: row.key,
        name: row.name,
        category: row.category,
        severity: row.severity,
        action: row.action
      }
    }
  }

  const custom = db.prepare('SELECT * FROM edge_custom_rules WHERE enabled = 1 ORDER BY id').all()
  for (const rule of custom) {
    const haystack = String(
      rule.field === 'ua' ? (req.headers['user-agent'] ?? '')
        : rule.field === 'ip' ? clientIp(req)
          : rule.field === 'method' ? req.method
            : rule.field === 'body' ? JSON.stringify(req.body ?? {})
              : req.originalUrl
    ).toLowerCase()
    const needle = String(rule.value ?? '').toLowerCase()
    let hit = false
    if (rule.operator === 'equals') hit = haystack === needle
    else if (rule.operator === 'starts_with') hit = haystack.startsWith(needle)
    else if (rule.operator === 'regex') {
      try { hit = new RegExp(rule.value, 'i').test(haystack) } catch { hit = false }
    } else hit = haystack.includes(needle)

    if (hit) {
      return {
        key: `CUS-${rule.id}`,
        name: rule.name,
        category: 'Custom',
        severity: 'medium',
        action: rule.action
      }
    }
  }
  return null
}

/* ---------------------------------------------------------------- events */

export function record (req, entry) {
  const config = settings()
  db.prepare(`INSERT INTO edge_events
    (at, ip, method, path, rule_key, rule_name, category, action, verdict, status, ua, ray, mode)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
    new Date().toISOString(),
    entry.ip ?? clientIp(req),
    req.method,
    String(req.originalUrl ?? req.path).slice(0, 300),
    entry.key ?? null,
    entry.name ?? null,
    entry.category ?? null,
    entry.action ?? null,
    entry.verdict,
    entry.status ?? null,
    String(req.headers['user-agent'] ?? '').slice(0, 200),
    entry.ray ?? null,
    config.mode
  )
  const count = db.prepare('SELECT COUNT(*) AS n FROM edge_events').get().n
  if (count > EVENT_CAP) {
    db.prepare('DELETE FROM edge_events WHERE id <= ?').run(
      db.prepare('SELECT id FROM edge_events ORDER BY id DESC LIMIT 1 OFFSET ?').get(EVENT_CAP).id
    )
  }
}

/* ------------------------------------------------------------ block pages */

const escapeHtml = (value) => String(value ?? '')
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

function blockPage ({ ip, ray, rule, at }) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Attention Required! | FEDNET Edge</title>
<style>
  :root { color-scheme: light; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#f6f7f9; color:#1b2532;
         font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif; }
  .card { width:100%; max-width:620px; background:#fff; border:1px solid #e4eaf1; border-radius:14px;
          box-shadow:0 18px 40px -24px rgba(16,32,52,.35); padding:34px 34px 26px; }
  .brand { display:flex; align-items:center; gap:10px; margin-bottom:22px; }
  .mark { width:32px; height:32px; border-radius:8px; background:#16324f; color:#fff; display:flex;
          align-items:center; justify-content:center; font-weight:700; font-size:13px; letter-spacing:.06em; }
  h1 { margin:0 0 10px; font-size:23px; font-weight:650; letter-spacing:-.015em; }
  p { margin:0 0 18px; font-size:13.5px; line-height:1.6; color:#5c6b7d; }
  dl { display:grid; grid-template-columns:140px 1fr; gap:8px 14px; margin:22px 0 0;
       font-size:12.5px; border-top:1px solid #eef2f6; padding-top:18px; }
  dt { color:#8494a8; font-size:10.5px; text-transform:uppercase; letter-spacing:.07em; font-weight:700; padding-top:2px; }
  dd { margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; word-break:break-all; }
  .foot { margin-top:24px; font-size:11px; color:#93a1b3; display:flex; justify-content:space-between; gap:12px; }
  .rule { display:inline-block; padding:2px 8px; border-radius:999px; background:#fbe9e9; color:#a52a2a;
          font-weight:700; font-size:10.5px; letter-spacing:.03em; }
</style></head>
<body><div class="card">
  <div class="brand"><span class="mark">F</span><strong>FEDNET Edge</strong></div>
  <h1>Sorry, you have been blocked</h1>
  <p>You are unable to access this resource. The request matched an edge security rule and was stopped
     before it reached the application. If you believe this is a mistake, contact the bureau service desk
     and quote the Ray ID below.</p>
  <p><span class="rule">${escapeHtml(rule?.key ?? 'ACL-0001')}</span>
     ${escapeHtml(rule?.name ?? 'Request denied by edge policy')}</p>
  <dl>
    <dt>Ray ID</dt><dd>${escapeHtml(ray)}</dd>
    <dt>Your IP</dt><dd>${escapeHtml(ip)}</dd>
    <dt>Rule</dt><dd>${escapeHtml(rule?.key ?? '—')} · ${escapeHtml(rule?.category ?? 'Access')}</dd>
    <dt>Timestamp</dt><dd>${escapeHtml(at)}</dd>
    <dt>Edge</dt><dd>${escapeHtml(RULESET.version)} · ${escapeHtml(RULESET.release)}</dd>
  </dl>
  <div class="foot"><span>Performance &amp; security by FEDNET Edge</span><span>UNCLASSIFIED // FOUO</span></div>
</div></body></html>`
}

function challengePage ({ ip, ray }) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Just a moment… | FEDNET Edge</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#f6f7f9;
         color:#1b2532; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif; }
  .card { width:100%; max-width:520px; background:#fff; border:1px solid #e4eaf1; border-radius:14px;
          box-shadow:0 18px 40px -24px rgba(16,32,52,.35); padding:32px; text-align:center; }
  h1 { margin:14px 0 8px; font-size:21px; font-weight:650; }
  p { margin:0; font-size:13px; color:#5c6b7d; line-height:1.6; }
  .spin { width:34px; height:34px; margin:6px auto 0; border-radius:50%; border:3px solid #e4eaf1;
          border-top-color:#16324f; animation:s 900ms linear infinite; }
  @keyframes s { to { transform:rotate(360deg); } }
  .meta { margin-top:20px; font-family:ui-monospace,Menlo,monospace; font-size:11px; color:#93a1b3; }
</style></head>
<body><div class="card">
  <div class="spin"></div>
  <h1>Checking your browser before accessing</h1>
  <p>This process is automatic. Your browser will be verified and you will be redirected shortly.
     A browser challenge was issued because this address matched an edge rule.</p>
  <div class="meta">Ray ${escapeHtml(ray)} · ${escapeHtml(ip)}</div>
</div></body></html>`
}

export function deny (req, res, rule, ip = clientIp(req), ray = crypto.randomBytes(8).toString('hex')) {
  const at = new Date().toISOString()
  res.setHeader('x-fednet-ray', ray)
  const wantsJson = req.path.startsWith('/api/') || String(req.headers.accept ?? '').includes('application/json')
  if (wantsJson) {
    return res.status(403).json({
      error: 'Request blocked by the edge',
      ray,
      ip,
      rule: rule?.key ?? 'ACL-0001',
      rule_name: rule?.name ?? 'Request denied by edge policy',
      category: rule?.category ?? 'Access',
      at
    })
  }
  res.status(403).type('html').send(blockPage({ ip, ray, rule, at }))
}

/* ---------------------------------------------------------------- the WAF */

export function waf (req, res, next) {
  // The edge cache serves the bundle and the stylesheet; they are not inspected.
  const inspectable = req.path === '/' || req.path.startsWith('/api/')
  if (!inspectable) return next()

  const level = securityLevel()
  const config = settings()
  const ip = clientIp(req, level)
  const ray = crypto.randomBytes(8).toString('hex')
  res.setHeader('x-fednet-ray', ray)

  const access = matchIpRule(ip)
  if (access && access.action === 'block') {
    record(req, { ip, key: `IP-${access.id}`, name: `IP access rule · ${access.cidr}`, category: 'Access', action: 'block', verdict: 'blocked', status: 403, ray })
    db.prepare('UPDATE edge_ip_rules SET hits = hits + 1 WHERE id = ?').run(access.id)
    return deny(req, res, { key: `IP-${access.id}`, name: `IP access rule · ${access.cidr}`, category: 'Access' }, ip, ray)
  }
  if (access && access.action === 'challenge') {
    record(req, { ip, key: `IP-${access.id}`, name: `IP access rule · ${access.cidr}`, category: 'Access', action: 'challenge', verdict: 'challenged', status: 403, ray })
    db.prepare('UPDATE edge_ip_rules SET hits = hits + 1 WHERE id = ?').run(access.id)
    res.setHeader('x-fednet-ray', ray)
    return res.status(403).type('html').send(challengePage({ ip, ray }))
  }
  if (access && access.action === 'allow') {
    // An allow rule takes the address out of inspection entirely.
    record(req, { ip, key: `IP-${access.id}`, name: `IP access rule · ${access.cidr}`, category: 'Access', action: 'allow', verdict: 'allowlisted', status: 200, ray })
    db.prepare('UPDATE edge_ip_rules SET hits = hits + 1 WHERE id = ?').run(access.id)
    return next()
  }

  if (config.mode === 'off') {
    record(req, { ip, verdict: 'allowed', status: 200, ray })
    return next()
  }

  if (overLimit(ip, config)) {
    record(req, { ip, key: RATE_RULE.key, name: RATE_RULE.name, category: RATE_RULE.category, action: 'block', verdict: config.mode === 'block' ? 'blocked' : 'logged', status: config.mode === 'block' ? 429 : 200, ray })
    if (config.mode === 'block') {
      res.setHeader('retry-after', String(config.rate_window))
      return res.status(429).json({ error: 'Rate limit exceeded', ray, ip, rule: RATE_RULE.key, limit: config.rate_limit, window: `${config.rate_window}s` })
    }
    return next()
  }

  const hit = evaluate(req)
  if (hit) {
    const blocked = config.mode === 'block' && hit.action === 'block'
    record(req, { ip, key: hit.key, name: hit.name, category: hit.category, action: hit.action, verdict: blocked ? 'blocked' : 'logged', status: blocked ? 403 : 200, ray })
    if (blocked) return deny(req, res, hit, ip, ray)
    return next()
  }

  record(req, { ip, verdict: 'allowed', status: 200, ray })
  next()
}

/* ------------------------------------------------------------------ guard */

export function edgeGuard (req, res, next) {
  const level = securityLevel()
  if (level === 'impossible') {
    // Mounted on the prefix, so every shape of the path is covered.
    if (!req.path.startsWith('/api/edge/internal')) return next()
    if (isAllowlisted(socketIp(req))) return next()
    return deny(req, res, { key: 'ACL-0001', name: 'Management network only', category: 'Access' }, socketIp(req))
  }
  // The protected path list is matched against the request path as written.
  if (!PROTECTED_PATHS.includes(req.path)) return next()
  if (isAllowlisted(clientIp(req, level))) return next()
  return deny(req, res, { key: 'ACL-0001', name: 'Management network only', category: 'Access' })
}

/* ------------------------------------------------------------------ stats */

export function stats () {
  const config = settings()
  const totals = db.prepare('SELECT verdict, COUNT(*) AS n FROM edge_events GROUP BY verdict').all()
  const byVerdict = Object.fromEntries(totals.map((row) => [row.verdict, row.n]))
  const events = db.prepare('SELECT COUNT(*) AS n FROM edge_events').get().n

  const topRules = db.prepare(`SELECT rule_key, rule_name, category, action, COUNT(*) AS hits
    FROM edge_events WHERE rule_key IS NOT NULL GROUP BY rule_key ORDER BY hits DESC LIMIT 8`).all()

  const topIps = db.prepare(`SELECT ip, COUNT(*) AS requests,
      SUM(CASE WHEN verdict = 'blocked' THEN 1 ELSE 0 END) AS blocked
    FROM edge_events GROUP BY ip ORDER BY requests DESC LIMIT 8`).all()

  const now = Date.now()
  const bucketsOut = []
  for (let i = 11; i >= 0; i -= 1) {
    const start = now - (i + 1) * 5 * 60 * 1000
    const end = now - i * 5 * 60 * 1000
    const label = new Date(end).toISOString().slice(11, 16)
    const rows = db.prepare(`SELECT verdict, COUNT(*) AS n FROM edge_events
      WHERE at >= ? AND at < ? GROUP BY verdict`).all(new Date(start).toISOString(), new Date(end).toISOString())
    const map = Object.fromEntries(rows.map((row) => [row.verdict, row.n]))
    bucketsOut.push({
      label,
      allowed: (map.allowed ?? 0) + (map.allowlisted ?? 0),
      blocked: (map.blocked ?? 0) + (map.challenged ?? 0),
      logged: map.logged ?? 0
    })
  }

  return {
    mode: config.mode,
    rateLimit: Number(config.rate_limit),
    rateWindow: Number(config.rate_window),
    ruleset: RULESET,
    counters: {
      requests: events,
      allowed: byVerdict.allowed ?? 0,
      allowlisted: byVerdict.allowlisted ?? 0,
      logged: byVerdict.logged ?? 0,
      blocked: byVerdict.blocked ?? 0,
      challenged: byVerdict.challenged ?? 0
    },
    topRules,
    topIps,
    series: bucketsOut
  }
}
