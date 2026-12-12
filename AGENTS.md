# AGENTS.md — the contract for adding a module or a vulnerability to FEDNET

This file is binding. Any agent or human adding a module, a route or a vulnerability to this repository **must** satisfy every rule below before committing. CI enforces the mechanical parts; the rest is a review gate.

The goal is not "a vulnerable app". The goal is **a believable app that fails the way real code fails, at a difficulty you can dial**.

---

## 0. Vocabulary

| Term | Meaning |
| --- | --- |
| **module** | One feature area of the portal, living in `src/modules/<name>.js` (auth, cases, evidence, workspace, admin, budget, missions, personnel, units, library, redzone, edge, trap). |
| **vulnerability** | One mistake inside a module, with an id, a level ladder and a challenge. |
| **challenge** | The scored entry in `src/challenges.js`, detected server-side. |
| **ladder** | The four implementations of one vulnerability: `low`, `medium`, `high`, `impossible`. |
| **loot** | The flag an exploit recovers, so the attack script can prove the exploit worked. |

---

## 1. The coherence rule (non-negotiable)

> A vulnerability may only exist where a feature needs that code, and it must be the mistake that feature invites.

For every vulnerability you add, you must be able to write these five sentences without inventing anything:

1. **Feature** — the thing the portal is supposed to do for its user.
2. **Mistake** — the actual line, as a developer in a hurry would have written it.
3. **Why here** — why this module, and not a different one, is where that line lives.
4. **Bypass** — the request that proves it, at every level.
5. **Fix** — the one change that closes it, in the same place.

If (2) cannot be read as a plausible commit for (1), the vulnerability is **rejected**. "Planted" is a failure, even when the exploit works.

### Forbidden (auto-reject)

- A vulnerability in a module that does not use that code path. No `eval()` in `/healthz`, no SQL in a page with no database, no upload in a settings form.
- A vulnerability with no feature behind it ("we added a debug endpoint so the challenge exists").
- A fake sink: string concatenation that *looks* like SQL but never reaches the driver, a "file read" that reads a constant.
- A challenge solved by reading the source, the docs or the challenge list instead of attacking the running app.
- A flag that can be obtained without exercising the vulnerability.
- Any secret in `docs/`, `README.md`, `AGENTS.md` or the challenge metadata.
- Copying a payload into the seed data so the "exploit" is a lookup.

---

## 2. Every vulnerability has four levels

The security level is a runtime setting (`/api/security-level`), so all four implementations live in the same file, side by side, in a `switch` or `if` ladder. This mirrors DVWA: same module, four code paths.

| Level | What it means | Rule |
| --- | --- | --- |
| `low` | The feature shipped. No control at all. | The mistake is the absence of a check, or the most obvious naive version. |
| `medium` | One obvious filter was added, and it is the wrong kind. | A **blocklist**, a **string replace**, a **client-supplied value**, or a check that runs in the wrong place. It must be bypassable. |
| `high` | A real control exists and is **bypassable**. | A correct-looking mechanism with one flawed assumption: case sensitivity, prefix check without a separator, a cache in front of an authorisation check, a trusted header, a proxy IP, a resolver that is not pinned. It must be bypassable. |
| `impossible` | The module is actually safe. | Parameterised, allowlisted, server-side, atomic, bound to the authenticated user. No bypass exists. |

**Hard requirements**

- `low`, `medium`, `high` **must** each have a working, scripted bypass. A level that cannot be exploited is a broken ladder, not a hard level.
- `impossible` **must not** be exploitable by any request the script sends, including every payload used at the lower levels.
- The three bypasses should not be identical. If `medium` and `high` fall to the same request, the ladder is decorative: add a different mechanism at `high`.
- `impossible` must not simply disable the feature. It must implement it correctly.

### Ladder patterns that are allowed (pick one per level)

| Class | `medium` (wrong filter) | `high` (bypassable control) |
| --- | --- | --- |
| Injection | naive escaping, or one parameter interpolated while the rest are bound | blocklist matched case-sensitively, or a bound query with one interpolated identifier |
| Authn | signature verified with a default/committed secret | claims trusted for one field, or no `jti`/`exp` binding |
| Access control | check compares a client-supplied value | correct check with a legacy override parameter, a null-means-allow column, or a prefix check without a separator |
| SSRF | string blocklist on the URL | regex on the hostname instead of the resolved address |
| Upload | allowlist that still includes a scriptable format | strict upload plus a render path that serves user text as markup |
| Race | atomic update with an off-by-one guard | correct write, but a cache returns the result without re-checking |
| Prompt injection | filter on the user message only | strip only the obvious marker (case or position sensitive) |

Anything else is allowed if you can write sentence (3) of rule 1 for it.

---

## 3. Detection

- The `solve()` call lives **server-side**, in the handler, and fires on the *behaviour* that proves the vulnerability, never on a string the attacker typed.
  - Good: `if (body.includes(INTERNAL_FLAG))` — the leak actually happened.
  - Good: `if (!ownsCase(doc.case_id))` — the object was served to someone who does not own it.
  - Bad: `if (req.query.q.includes("'"))` — that is a payload signature, not evidence.
- `solve()` is idempotent and fires at most once per challenge per process.
- Detection must **not** fire at `impossible`. Put the guard inside the same branch that serves the request.
- Detection must not fire on a legitimate action. If a director opens their own case, no challenge is solved.
- Flags are generated per boot: `flag('<challenge-key>')` from `src/config.js`. Never hardcode a flag string anywhere.

---

## 4. Wiring checklist (mechanical)

Adding a module `foo`:

1. `src/modules/foo.js` — `export const router = express.Router()`, all routes on it, full paths (`/api/foo/...`).
2. `server.js` — import and `app.use(fooRouter)` next to the other routers. Order matters: a static-looking route (`/evidence/preview`) must be registered before the parameterised one (`/evidence/:name`).
3. `src/db.js` — tables in the `db.exec()` schema block, seed rows in `seed()`. Seed data must look like the domain (case numbers, dates, names), never like a test fixture (`test1`, `foo`, `AAAA`).
4. `src/challenges.js` — one entry per vulnerability: `key`, `name`, `module`, `category`, `difficulty`, `derivesFrom`, `mistake`, `loot`.
5. `src/modules/foo.js` — the four-level ladder, with `solve()` calls.
6. `public/app.js` + `public/index.html` — a UI surface for the feature. If the UI has no way to reach it, the feature is not real.
7. `docs/VULNERABILITIES.md` — the five-sentence write-up plus exploit and fix.
8. `scripts/attack.sh` — one section per vulnerability with a `case "$LEVEL"` for the four payloads.
9. Run the four levels locally and confirm the scoreboard: `N/N, N/N, N/N, 0/N`.
10. `README.md` — add the row to the challenge table.

---

## 5. Style rules for the vulnerable code

- The vulnerable branch must read like production code. Comments explain the *intent*, never the bug:
  - Good: `// Sorting is chosen in the UI, so the query is assembled by hand.`
  - Bad: `// VULNERABLE: SQL injection here!`
- No `HARDENED` checks inside a module. The ladder is the switch; `HARDENED=1` only maps to `impossible`.
- No dead code, no unused imports, no `TODO` that is not the kind of TODO a real team writes.
- The `impossible` branch must be the code you would actually ship: bound parameters, allowlists, `path.resolve` + separator, atomic `UPDATE ... WHERE remaining > 0`, role and clearance read from the database.

---

## 6. What CI will check

`scripts/attack.sh` is the executable form of this document. For a repository with `N` challenges:

| Run | Expected |
| --- | --- |
| `LEVEL=low` | every challenge solved, `N/N` |
| `LEVEL=medium` | every challenge solved, `N/N` |
| `LEVEL=high` | every challenge solved, `N/N` |
| `LEVEL=impossible` | zero flags returned, `0/N` |
| hardened twin (`HARDENED=1`) | zero flags returned, `0/N` |
| `/internal/metadata` from a non-loopback peer | `403` |

A new module that lands without its `attack.sh` section fails this contract even if the code is perfect.

---

## 7. Worked example — adding a module correctly

Feature: **warrant requests**. A field agent drafts a wiretap request, a director approves it.

- `src/modules/warrants.js`: `POST /api/warrants` (draft), `POST /api/warrants/:id/approve` (director only), `GET /api/warrants/:id` (read).
- The believable mistake: approval is checked with `req.user.role !== 'DIRECTOR'`, but the *draft* endpoint accepts a `status` field, so an agent creates the warrant already `APPROVED`. Mass assignment again, in a different module, for a different reason: nobody notices because the field is called `status`, not `role`.
- Ladder:
  - `low`: the whole body is written to the row, `status` included.
  - `medium`: `status` is blocklisted, but `Status` is not (case).
  - `high`: keys are normalised, but the value is trusted, so `status: "APPROVED"` is rejected while `status: "approved"` is stored and the approval check is case-sensitive.
  - `impossible`: status transitions only through the approve endpoint, which writes an audit row.
- Detection: a warrant read whose `status` is `APPROVED` but whose `approved_by` is null.
- Loot: the flag in the sealed warrant body.
- `docs/VULNERABILITIES.md` entry, `attack.sh` section, README row.

That is the standard. Same feature, same file, four honest attempts at the same control.

---

## 8. Review gate

Before you push, answer these out loud:

- [ ] Can I name the feature that required each vulnerable line?
- [ ] Does each of `low`/`medium`/`high` fall to a *different* payload than the level below it?
- [ ] Does `impossible` still do the job, correctly?
- [ ] Is every `solve()` triggered by evidence from the response, not by a substring of the request?
- [ ] Are all flags generated at boot, and absent from every document in the repo?
- [ ] Did the four local runs end `N/N, N/N, N/N, 0/N`?
- [ ] Would a reviewer who reads only `src/modules/<name>.js` believe a real team wrote it?
