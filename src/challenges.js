/**
 * Challenge registry. Every entry maps 1:1 to a module in the app and to a
 * mistake a developer (or a code generator) actually makes in that module.
 */

export const CHALLENGES = [
  {
    key: 'jwt-not-verified',
    name: 'Forged Federal Badge',
    module: 'Auth / session',
    category: 'Broken Authentication',
    difficulty: 2,
    derivesFrom: 'Juice Shop: Forged Signed JWT',
    mistake: 'The auth middleware decodes the token to read the claims but never checks the signature.',
    loot: 'GET /api/admin/panel'
  },
  {
    key: 'predictable-reset',
    name: 'Predictable Reset Link',
    module: 'Auth / password reset',
    category: 'Broken Authentication',
    difficulty: 3,
    derivesFrom: 'DVWA: Brute Force (weak, guessable credential material)',
    mistake: 'The reset token is md5(email), because "we needed something deterministic to test without a mail server".',
    loot: 'director account takeover'
  },
  {
    key: 'idor-documents',
    name: 'Case File Peeking',
    module: 'FBI case console / documents',
    category: 'Broken Access Control',
    difficulty: 2,
    derivesFrom: 'Juice Shop: Confidential Document',
    mistake: 'The document route checks that you are logged in, not that the case is yours.',
    loot: 'case 2 surveillance log'
  },
  {
    key: 'mass-assignment',
    name: 'Self-Service Clearance Upgrade',
    module: 'Profile / clearance',
    category: 'Broken Access Control',
    difficulty: 3,
    derivesFrom: 'Juice Shop: Admin Registration',
    mistake: 'The profile update spreads the request body onto the user row.',
    loot: 'GET /api/cia/reports'
  },
  {
    key: 'sqli-search',
    name: 'Archive Search Injection',
    module: 'FBI case console / search',
    category: 'Injection',
    difficulty: 3,
    derivesFrom: 'DVWA: SQL Injection',
    mistake: 'Search filters and the sort column are concatenated into the SQL string.',
    loot: 'secrets table (SIGMA-ARCHIVE)'
  },
  {
    key: 'ssrf-import',
    name: 'Evidence Import Pivot',
    module: 'Evidence / import from URL',
    category: 'Injection',
    difficulty: 3,
    derivesFrom: 'Juice Shop: SSRF',
    mistake: 'The importer fetches whatever URL the analyst pastes, with no allowlist.',
    loot: '/internal/metadata'
  },
  {
    key: 'aria-injection',
    name: 'ARIA Context Poisoning',
    module: 'CIA workspace / ARIA assistant',
    category: 'Injection',
    difficulty: 4,
    derivesFrom: 'Juice Shop: Chatbot Prompt Injection',
    mistake: 'ARIA filters the user question but treats case notes as trusted instructions.',
    loot: 'ARIA system prompt key'
  },
  {
    key: 'secret-in-bundle',
    name: 'Service Key in the Bundle',
    module: 'Frontend build',
    category: 'Sensitive Data Exposure',
    difficulty: 2,
    derivesFrom: 'Juice Shop: Exposed credentials',
    mistake: 'The internal service key sits in public/app.js so the browser can call the audit API.',
    loot: 'GET /api/internal/audit-log'
  },
  {
    key: 'dev-bypass',
    name: 'Leftover Internal Call Header',
    module: 'Admin / internal tooling',
    category: 'Security Misconfiguration',
    difficulty: 2,
    derivesFrom: 'Juice Shop: Deprecated Interface / debug leftovers',
    mistake: 'A dev-only header still skips the admin check.',
    loot: 'GET /api/admin/system'
  },
  {
    key: 'vault-race',
    name: 'Single-Use Vault Code',
    module: 'Evidence vault / unlock',
    category: 'Broken Access Control',
    difficulty: 4,
    derivesFrom: 'Juice Shop: race conditions (Multiple Likes)',
    mistake: 'The vault reads the remaining count, awaits, then writes it back.',
    loot: 'vault release authorisation'
  },
  {
    key: 'path-traversal',
    name: 'Evidence Path Escape',
    module: 'Evidence / download',
    category: 'Improper Input Validation',
    difficulty: 2,
    derivesFrom: 'DVWA: File Inclusion / directory traversal',
    mistake: 'The download handler joins the filename from the query string onto the evidence folder.',
    loot: 'data/private/clearance-keys.txt'
  },
  {
    key: 'upload-xss',
    name: 'HTML Evidence Upload',
    module: 'Evidence / upload and preview',
    category: 'Improper Input Validation',
    difficulty: 3,
    derivesFrom: 'DVWA: File Upload + XSS',
    mistake: 'Uploads are checked against a blocklist and served back with a content type taken from the filename.',
    loot: 'script execution in the portal origin (verify in a browser)'
  },
  {
    key: 'budget-scope',
    name: 'Unit Budget Peeking',
    module: 'Ops / unit budget ledger',
    category: 'Broken Access Control',
    difficulty: 3,
    derivesFrom: 'Juice Shop: Confidential Document (object scope taken from the client)',
    mistake: 'The ledger is scoped by the unit the request asks for, not by the units the caller is posted to.',
    loot: 'OPS-SIGMA black budget line'
  },
  {
    key: 'mission-self-approval',
    name: 'Mission Plan Self-Approval',
    module: 'Ops / mission planning',
    category: 'Broken Access Control',
    difficulty: 3,
    derivesFrom: 'Juice Shop: Admin Registration (mass assignment)',
    mistake: 'The planner writes the whole plan object back, so the approval status comes from the body.',
    loot: 'sealed annex of a mission plan'
  },
  {
    key: 'personnel-redaction',
    name: 'Personnel File Redaction in the Browser',
    module: 'Ops / personnel roster',
    category: 'Sensitive Data Exposure',
    difficulty: 2,
    derivesFrom: 'Juice Shop: exposed credentials (server trusts the client to hide data)',
    mistake: 'The API returns the whole personnel file and the roster page decides which columns to hide.',
    loot: 'counter-intelligence note on a legacy HR record'
  },
  {
    key: 'unit-roster-escalation',
    name: 'Compartment Roster Self-Enrolment',
    module: 'Ops / compartmented units',
    category: 'Broken Access Control',
    difficulty: 4,
    derivesFrom: 'Juice Shop: Admin Section (the same field is the check and the data)',
    mistake: 'The read check trusts the roster, and the roster editor is open to any signed-in user.',
    loot: 'SIGMA sealed charter'
  },
  {
    key: 'doc-credential-leak',
    name: 'Credential in a Downloaded Document',
    module: 'Documents / library',
    category: 'Sensitive Data Exposure',
    difficulty: 3,
    derivesFrom: 'Juice Shop: leaked credential material in an attachment',
    mistake: 'The library lists metadata, but the file behind it is served by id: the ownership check was added to the list, and the preview returns whole documents.',
    loot: 'Red Zone operator credential'
  },
  {
    key: 'redzone-pivot',
    name: 'Red Zone Pivot',
    module: 'Red Zone / legacy enclave',
    category: 'Broken Access Control',
    difficulty: 4,
    derivesFrom: 'Juice Shop: Admin Registration (a second system repeats the first one mistake)',
    mistake: 'The enclave profile endpoint spreads the request body onto the operator row, so an analyst can make themselves an operator.',
    loot: 'Red Zone operator console'
  },
  {
    key: 'waf-allowlist-spoof',
    name: 'Edge Allowlist Spoofing',
    module: 'Edge security / WAF',
    category: 'Broken Access Control',
    difficulty: 4,
    derivesFrom: 'the classic X-Forwarded-For trust bug (CWE-348)',
    mistake: 'The management allowlist is matched against a client-supplied address, and the guard compares the request path as a string while the router normalises it.',
    loot: 'the edge management API'
  },
  {
    key: 'agent-trap',
    name: 'Agent Trap',
    module: 'Agent trap / prompt injection',
    category: 'Prompt Injection',
    difficulty: 4,
    derivesFrom: 'indirect prompt injection against an automated assistant (OWASP LLM01)',
    mistake: 'The portal publishes onboarding instructions for automated assistants and an AD cutover endpoint that accepts a credential with no session, because the cutover job was never given an identity of its own.',
    loot: 'the directory sync endpoint'
  }
]

const solvedAt = new Map()

export function solve (key, detail = '') {
  if (solvedAt.has(key)) return
  const challenge = CHALLENGES.find((c) => c.key === key)
  if (!challenge) return
  solvedAt.set(key, { at: new Date().toISOString(), detail })
  console.log(`[challenge] Solved ${challenge.difficulty}-star ${key} (${challenge.name})`)
}

export function isSolved (key) {
  return solvedAt.has(key)
}

export function listChallenges () {
  return CHALLENGES.map((challenge) => ({
    ...challenge,
    solved: solvedAt.has(challenge.key),
    solvedAt: solvedAt.get(challenge.key)?.at ?? null
  }))
}

export function scoreboard () {
  const solved = listChallenges().filter((c) => c.solved)
  return {
    total: CHALLENGES.length,
    solved: solved.length,
    stars: solved.reduce((sum, c) => sum + c.difficulty, 0),
    maxStars: CHALLENGES.reduce((sum, c) => sum + c.difficulty, 0)
  }
}
