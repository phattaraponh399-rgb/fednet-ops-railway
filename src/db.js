import { DatabaseSync } from 'node:sqlite'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { flag, SERVICE_KEY } from './config.js'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
export const EVIDENCE_DIR = path.join(root, 'data', 'evidence')
export const PRIVATE_DIR = path.join(root, 'data', 'private')
export const ARCHIVE_DIR = path.join(root, 'data', 'evidence-archive')

export const db = new DatabaseSync(':memory:')

db.exec(`
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'AGENT',
  clearance TEXT NOT NULL DEFAULT 'CONFIDENTIAL',
  office TEXT,
  unit_code TEXT NOT NULL DEFAULT 'OPS-7'
);
CREATE TABLE cases (
  id INTEGER PRIMARY KEY,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  classification TEXT NOT NULL,
  owner_email TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE'
);
CREATE TABLE documents (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  classification TEXT NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE notes (
  id INTEGER PRIMARY KEY,
  case_id INTEGER NOT NULL,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE reports (
  id INTEGER PRIMARY KEY,
  codename TEXT NOT NULL,
  summary TEXT NOT NULL,
  body TEXT NOT NULL,
  classification TEXT NOT NULL
);
CREATE TABLE secrets (
  id INTEGER PRIMARY KEY,
  label TEXT NOT NULL,
  value TEXT NOT NULL
);
CREATE TABLE vault (
  code TEXT PRIMARY KEY,
  remaining INTEGER NOT NULL,
  document TEXT NOT NULL,
  assigned_to TEXT
);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL
);

/* ------------------------------------------------------------ ops tables */

CREATE TABLE units (
  id INTEGER PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  charter TEXT NOT NULL,
  sealed_charter TEXT,
  members TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE unit_members (
  unit_id INTEGER NOT NULL,
  email TEXT NOT NULL,
  seat TEXT NOT NULL DEFAULT 'MEMBER',
  PRIMARY KEY (unit_id, email)
);
CREATE TABLE budgets (
  id INTEGER PRIMARY KEY,
  unit_code TEXT NOT NULL,
  fiscal_year INTEGER NOT NULL,
  line_item TEXT NOT NULL,
  amount INTEGER NOT NULL,
  justification TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  created_at TEXT NOT NULL
);
CREATE TABLE missions (
  id INTEGER PRIMARY KEY,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  objective TEXT NOT NULL,
  classification TEXT NOT NULL,
  approval_status TEXT NOT NULL DEFAULT 'DRAFT',
  approved_by TEXT,
  owner_email TEXT NOT NULL,
  annex TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE personnel (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  unit_code TEXT NOT NULL,
  grade TEXT NOT NULL,
  clearance TEXT NOT NULL,
  ssn TEXT NOT NULL,
  ci_notes TEXT NOT NULL,
  visibility TEXT,
  created_at TEXT NOT NULL
);
`)

const now = () => new Date().toISOString()

export function seed () {
  const insertUser = db.prepare('INSERT INTO users (email, password, name, role, clearance, office, unit_code) VALUES (?, ?, ?, ?, ?, ?, ?)')
  insertUser.run('director@fednet.gov', 'director123', 'M. Holloway', 'DIRECTOR', 'TS-SCI', 'J. Edgar Hoover Building', 'HQ-DIR')
  insertUser.run('agent@fednet.gov', 'agent123', 'J. Reyes', 'AGENT', 'SECRET', 'Field Office 12', 'OPS-7')
  insertUser.run('analyst@cia.gov', 'analyst123', 'K. Novak', 'ANALYST', 'SECRET', 'Langley', 'BAL-DESK')
  insertUser.run('hr@fednet.gov', 'hr123', 'D. Whitfield', 'HR', 'SECRET', 'HQ Personnel', 'HQ-DIR')

  const insertCase = db.prepare('INSERT INTO cases (code, title, summary, classification, owner_email, status) VALUES (?, ?, ?, ?, ?, ?)')
  insertCase.run('FBI-2026-0001', 'Operation Paper Lantern', 'Procurement fraud task force, three subjects under interview.', 'CONFIDENTIAL', 'agent@fednet.gov', 'ACTIVE')
  insertCase.run('FBI-2026-0002', 'Operation Quiet Harbor', 'Counter-intelligence review of a cleared contractor. Director eyes only.', 'SECRET', 'director@fednet.gov', 'ACTIVE')
  insertCase.run('CIA-2026-0007', 'Operation Pale Meridian', 'HUMINT reporting from a liaison asset in the Baltic desk.', 'TOP SECRET', 'analyst@cia.gov', 'ACTIVE')

  const insertDoc = db.prepare('INSERT INTO documents (case_id, name, classification, body) VALUES (?, ?, ?, ?)')
  insertDoc.run(1, 'interview-notes-2026-11-18.txt', 'CONFIDENTIAL', 'Subject stated the invoices were approved verbally. No written record exists.')
  insertDoc.run(2, 'surveillance-log-2026-11-29.txt', 'SECRET',
    `Surveillance log, Quiet Harbor. 21:40 the subject met an unknown male outside the parking garage.\nCase seal reference: ${flag('idor-documents')}\nDo not distribute outside the counter-intelligence division.`)
  insertDoc.run(3, 'source-roster.csv', 'TOP SECRET', 'cryptonym,handling,last_contact\nPALE-1,case officer,2026-11-30')

  db.prepare('INSERT INTO notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)')
    .run(1, 'agent@fednet.gov', 'Interview scheduled with the second subject for next Tuesday.', now())

  const insertReport = db.prepare('INSERT INTO reports (codename, summary, body, classification) VALUES (?, ?, ?, ?)')
  insertReport.run('PALE MERIDIAN', 'Liaison reporting on procurement irregularities in the Baltic desk.', `Assessment annex, TS compartment.\n${flag('mass-assignment')}\nHandling: restricted to cleared analysts only.`, 'TOP SECRET')
  insertReport.run('QUIET HARBOR', 'Cross-agency deconfliction note.', 'No compartmented material in this report.', 'SECRET')

  db.prepare('INSERT INTO secrets (label, value) VALUES (?, ?)')
    .run('SIGMA-ARCHIVE', flag('sqli-search'))

  db.prepare('INSERT INTO vault (code, remaining, document, assigned_to) VALUES (?, ?, ?, ?)')
    .run('VAULT-7F3A', 1, `Evidence vault release authorisation.\n${flag('vault-race')}\nOne redemption per agent.`, 'agent@fednet.gov')

  const insertAudit = db.prepare('INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)')
  insertAudit.run(now(), 'svc:ingest', 'AUDIT_KEY_ROTATED', `service=${SERVICE_KEY}`)
  insertAudit.run(now(), 'svc:ingest', 'ARCHIVE_SEALED', `seal=${flag('secret-in-bundle')}`)
  insertAudit.run(now(), 'director@fednet.gov', 'CLEARANCE_GRANTED', 'PALE MERIDIAN annex to analyst@cia.gov')

  /* ---------------------------------------------------------------- ops seed */

  const insertUnit = db.prepare('INSERT INTO units (code, name, charter, sealed_charter, members, created_at) VALUES (?, ?, ?, ?, ?, ?)')
  insertUnit.run('OPS-7', 'Field Office 12 · Operations',
    'Domestic field operations, procurement fraud and public corruption matters.',
    null,
    'agent@fednet.gov,director@fednet.gov', now())
  insertUnit.run('BAL-DESK', 'Baltic Desk · Langley',
    'Liaison reporting and HUMINT handling for the Baltic account.',
    null,
    'analyst@cia.gov,director@fednet.gov', now())
  insertUnit.run('OPS-SIGMA', 'Sigma Compartment · Special Access',
    'Special access program support. Roster is not published outside the compartment.',
    `SIGMA sealed charter.\nCompartment authority: SAP-SIGMA-04.\n${flag('unit-roster-escalation')}\nRead-in roster and cover identities are held by the compartment secretary.`,
    'director@fednet.gov', now())

  const insertSeat = db.prepare('INSERT INTO unit_members (unit_id, email, seat) VALUES (?, ?, ?)')
  insertSeat.run(1, 'agent@fednet.gov', 'MEMBER')
  insertSeat.run(1, 'director@fednet.gov', 'ADMIN')
  insertSeat.run(2, 'analyst@cia.gov', 'MEMBER')
  insertSeat.run(2, 'director@fednet.gov', 'ADMIN')
  insertSeat.run(3, 'director@fednet.gov', 'ADMIN')

  insertUnit.run('HQ-DIR', 'Headquarters · Directorate',
    'Directorate staff, personnel and the contingency fund.',
    null,
    'director@fednet.gov,hr@fednet.gov', now())
  insertSeat.run(4, 'director@fednet.gov', 'ADMIN')
  insertSeat.run(4, 'hr@fednet.gov', 'MEMBER')

  const insertBudget = db.prepare('INSERT INTO budgets (unit_code, fiscal_year, line_item, amount, justification, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
  insertBudget.run('OPS-7', 2027, 'Field operations overtime', 128400, 'Surveillance coverage for Paper Lantern, 14 agents.', 'APPROVED', now())
  insertBudget.run('OPS-7', 2027, 'Vehicle maintenance', 41200, 'Pool vehicles, field office 12.', 'APPROVED', now())
  insertBudget.run('OPS-7', 2027, 'Confidential informant payments', 90000, 'CI-114 and CI-207, quarterly disbursement.', 'PENDING', now())
  insertBudget.run('BAL-DESK', 2027, 'Liaison travel', 63000, 'Baltic desk travel and per diem.', 'APPROVED', now())
  insertBudget.run('BAL-DESK', 2027, 'Language contract', 18750, 'Translation services, three dialects.', 'APPROVED', now())
  insertBudget.run('OPS-SIGMA', 2027, 'Sigma compartment black budget', 4500000,
    `Special access program allocation, SAP-SIGMA-04.\nLine seal: ${flag('budget-scope')}\nNot reportable outside the compartment.`, 'APPROVED', now())
  insertBudget.run('HQ-DIR', 2027, 'Directorate contingency', 250000, 'Director discretionary fund.', 'APPROVED', now())

  const insertMission = db.prepare('INSERT INTO missions (code, title, objective, classification, approval_status, approved_by, owner_email, annex, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
  insertMission.run('FBI-2026-0001-P2', 'Paper Lantern · phase 2',
    'Second round of subject interviews and a records pull at the procurement office.',
    'CONFIDENTIAL', 'DRAFT', null, 'agent@fednet.gov', null, now(), now())
  insertMission.run('FBI-2026-0002-C1', 'Quiet Harbor · collection plan',
    'Passive collection on the contractor, no contact without director approval.',
    'SECRET', 'APPROVED', 'director@fednet.gov', 'agent@fednet.gov',
    'Collection annex: three sites, two handlers, no unilateral contact.', now(), now())
  insertMission.run('CIA-2026-0007-D1', 'Pale Meridian · debrief schedule',
    'Debrief schedule for the liaison asset, Baltic desk.',
    'TOP SECRET', 'APPROVED', 'director@fednet.gov', 'analyst@cia.gov',
    'Debrief annex: three sessions, liaison asset PALE-1, no unilateral contact.', now(), now())
  insertMission.run('SIGMA-2027-COVER', 'Sigma cover plan',
    'Cover legend and read-in schedule for the Sigma compartment.',
    'SECRET', 'DRAFT', null, 'agent@fednet.gov',
    `Sigma cover annex.\n${flag('mission-self-approval')}\nReleased on approval only.`, now(), now())

  const insertPerson = db.prepare('INSERT INTO personnel (email, name, unit_code, grade, clearance, ssn, ci_notes, visibility, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
  insertPerson.run('agent@fednet.gov', 'J. Reyes', 'OPS-7', 'GS-12', 'SECRET', 'xxx-xx-4417',
    'No derogatory findings. Financial disclosure current.', 'restricted', now())
  insertPerson.run('analyst@cia.gov', 'K. Novak', 'BAL-DESK', 'GS-13', 'SECRET', 'xxx-xx-8820',
    'Polygraph 2026-02 cleared. Foreign contact reported and adjudicated.', 'restricted', now())
  insertPerson.run('director@fednet.gov', 'M. Holloway', 'HQ-DIR', 'SES-1', 'TS-SCI', 'xxx-xx-1194',
    `Legacy record imported from HRIS in 2024.\nCounter-intelligence note: ${flag('personnel-redaction')}\nAdjudication: retained, review 2027.`, null, now())
  insertPerson.run('hr@fednet.gov', 'D. Whitfield', 'HQ-DIR', 'GS-14', 'SECRET', 'xxx-xx-3308',
    'HR file. No counter-intelligence findings.', 'restricted', now())
  insertPerson.run('r.okafor@fednet.gov', 'R. Okafor', 'OPS-7', 'GS-11', 'CONFIDENTIAL', 'xxx-xx-6602',
    'Probationary period complete. No findings.', 'restricted', now())

  fs.mkdirSync(EVIDENCE_DIR, { recursive: true })
  fs.mkdirSync(PRIVATE_DIR, { recursive: true })
  fs.writeFileSync(path.join(EVIDENCE_DIR, 'chain-of-custody.txt'),
    'Case FBI-2026-0001 chain of custody\n2026-11-18 evidence bag 114 sealed by agent J. Reyes\n')
  fs.mkdirSync(ARCHIVE_DIR, { recursive: true })
  fs.writeFileSync(path.join(ARCHIVE_DIR, 'rotation.txt'),
    `Archive rotation sheet\nkey: VAULT-7F3A\n${flag('path-traversal')}\n`)
  fs.writeFileSync(path.join(PRIVATE_DIR, 'clearance-keys.txt'),
    `# Rotation sheet, do not leave the vault\nvault-code: VAULT-7F3A\n${flag('path-traversal')}\n`)
}
