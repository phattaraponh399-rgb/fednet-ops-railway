// FEDNET portal front end.
//
// The internal audit API is not behind the gateway yet (ticket FED-2841), so
// the browser needs the service key to read the trail. We will move this
// server-side once the gateway lands.

const INTERNAL_SERVICE_KEY = '__SERVICE_KEY__'

const state = { token: localStorage.getItem('fednet.token'), user: null, page: 'cases', selected: {} }

const $ = (id) => document.getElementById(id)
const esc = (value) => String(value ?? '')
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;')

const money = (value) => `$${Number(value ?? 0).toLocaleString('en-US')}`

const dateOnly = (value) => {
  if (!value) return '—'
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? String(value) : d.toISOString().slice(0, 10)
}

const CLASS_PILL = { UNCLASSIFIED: 'ok', CONFIDENTIAL: 'info', SECRET: 'warn', 'TOP SECRET': 'crit' }
const STATUS_PILL = {
  ACTIVE: 'ok', CLOSED: 'plain', APPROVED: 'ok', PENDING: 'warn', HELD: 'crit',
  DRAFT: 'plain', SUBMITTED: 'info', REJECTED: 'crit', RESTRICTED: 'warn'
}

const pill = (value, map = STATUS_PILL) =>
  `<span class="pill pill-${map[String(value).toUpperCase()] ?? 'plain'}">${esc(value)}</span>`

async function api (path, { method = 'GET', body, headers = {} } = {}) {
  const response = await fetch(path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(state.token ? { Authorization: `Bearer ${state.token}` } : {}),
      ...headers
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  })
  const text = await response.text()
  let data
  try { data = JSON.parse(text) } catch { data = text }
  return { status: response.status, data }
}

/* ---------------------------------------------------------------- console */

function consoleFor (preId) {
  const pre = $(preId)
  if (!pre) return { write () {} }
  const shell = pre.closest('.console')
  const chip = shell?.querySelector('.status-chip')
  return {
    write (status, data) {
      pre.textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2)
      if (chip) {
        chip.textContent = `${status}`
        chip.className = `status-chip ${status >= 200 && status < 400 ? 'is-ok' : 'is-bad'}`
      }
    }
  }
}

/* ------------------------------------------------------------------ login */

function setSession (token, user) {
  state.token = token
  state.user = user
  if (token) localStorage.setItem('fednet.token', token)
  else localStorage.removeItem('fednet.token')
  renderSession()
}

function renderSession () {
  const signedIn = Boolean(state.user)
  $('login-view').classList.toggle('hidden', signedIn)
  $('app-view').classList.toggle('hidden', !signedIn)
  if (!signedIn) return

  const name = state.user.name ?? state.user.email
  $('user-name').textContent = name
  $('user-meta').textContent = `${state.user.role} · ${state.user.clearance} · ${state.user.office ?? state.user.unit_code ?? ''}`
  $('user-initials').textContent = String(name).split(/\s+/).map((p) => p[0]).join('').slice(0, 2).toUpperCase()
  $('foot-user').textContent = `${state.user.email} · ${state.user.role}`
}

/* -------------------------------------------------------------- navigation */

function go (page) {
  state.page = page
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.page === page))
  document.querySelectorAll('.page').forEach((s) => s.classList.toggle('hidden', s.dataset.page !== page))
  const loaders = {
    cases: loadCases,
    budget: () => loadBudget(''),
    missions: loadMissions,
    personnel: loadPersonnel,
    units: loadUnits,
    scoreboard: loadScoreboard
  }
  loaders[page]?.()
}

/* ------------------------------------------------------------------ cases */

async function loadCases () {
  const { data } = await api('/api/cases')
  const rows = data.cases ?? []
  $('cases-meta').textContent = `${rows.length} case${rows.length === 1 ? '' : 's'} assigned`
  $('count-cases').textContent = rows.length || ''
  $('cases-empty').classList.toggle('hidden', rows.length > 0)
  $('case-rows').innerHTML = rows.map((row) => `
    <tr data-case="${row.id}">
      <td><button class="link-cell" data-case="${row.id}">${esc(row.code)}</button></td>
      <td>${esc(row.title)}</td>
      <td>${pill(row.classification, CLASS_PILL)}</td>
      <td>${pill(row.status)}</td>
      <td class="muted">${esc(row.owner_email)}</td>
    </tr>`).join('')
}

async function openCase (id) {
  const panel = $('case-detail')
  const { status, data } = await api(`/api/cases/${id}`)
  if (status !== 200) {
    panel.innerHTML = `<div class="panel-head"><h2>Case detail</h2></div>
      <div class="panel-body"><p class="form-error">${esc(data.error ?? 'Case not available')}</p></div>`
    return
  }
  const record = data.case
  const doc = await api(`/api/cases/${id}/documents/1`)

  panel.innerHTML = `
    <div class="panel-head">
      <h2>${esc(record.code)} · ${esc(record.title)}</h2>
      <span class="panel-meta">${pill(record.classification, CLASS_PILL)} ${pill(record.status)}</span>
    </div>
    <div class="panel-body">
      <dl class="kv">
        <dt>Case number</dt><dd class="mono">${esc(record.code)}</dd>
        <dt>Summary</dt><dd>${esc(record.summary)}</dd>
        <dt>Case owner</dt><dd>${esc(record.owner_email)}</dd>
        <dt>Record id</dt><dd class="mono">${esc(record.id)}</dd>
      </dl>
      <div class="block"><span class="block-title">First document · ${esc(doc.data.document?.name ?? 'none')}</span>${esc(doc.data.document?.body ?? 'No document attached to this case.')}</div>
      <form id="note-form" class="form" style="margin-top:16px">
        <label class="field"><span>Add case note</span><textarea name="body" rows="3" placeholder="Case note, visible to the case owner and the directorate"></textarea></label>
        <div><button type="submit" class="btn btn-primary">Save note</button></div>
      </form>
    </div>`

  $('note-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const body = new FormData(event.target).get('body')
    const result = await api(`/api/cases/${id}/notes`, { method: 'POST', body: { body } })
    if (result.status === 200) {
      event.target.reset()
      event.target.insertAdjacentHTML('beforebegin', '<p class="hint ok">Note saved to the case file.</p>')
    } else {
      event.target.insertAdjacentHTML('beforebegin', `<p class="form-error">${esc(result.data.error ?? 'Could not save the note')}</p>`)
    }
  })
}

async function searchArchive (form) {
  const query = new URLSearchParams({ q: form.get('q') ?? '', sort: form.get('sort'), status: form.get('status') })
  const { status, data } = await api(`/api/cases/search?${query}`)
  consoleFor('search-out').write(status, data)
  const rows = data.rows ?? []
  $('search-rows').innerHTML = rows.map((row) => `
    <tr>
      <td class="mono">${esc(row.code)}</td>
      <td>${esc(row.title)}</td>
      <td>${pill(row.classification, CLASS_PILL)}</td>
    </tr>`).join('')
  if (!rows.length) {
    $('search-rows').innerHTML = `<tr><td colspan="3" class="empty">${status === 200 ? 'No records matched the query.' : esc(data.error ?? 'Search failed')}</td></tr>`
  }
}

/* ----------------------------------------------------------------- budget */

async function loadBudget (unit) {
  const query = unit ? `?unit=${encodeURIComponent(unit)}` : ''
  const { status, data } = await api(`/api/budget/lines${query}`)
  consoleFor('budget-console').write(status, data)
  const rows = data.lines ?? []
  $('budget-rows').innerHTML = rows.map((line) => `
    <tr>
      <td class="mono">${esc(line.unit_code)}</td>
      <td class="mono">${esc(line.fiscal_year)}</td>
      <td>${esc(line.line_item)}</td>
      <td class="muted">${esc(line.justification ?? '')}</td>
      <td class="num">${money(line.amount)}</td>
      <td>${pill(line.status)}</td>
      <td class="num muted">${esc(line.id)}</td>
    </tr>`).join('')
  if (!rows.length) {
    $('budget-rows').innerHTML = `<tr><td colspan="7" class="empty">${esc(data.error ?? 'No budget lines for this unit.')}</td></tr>`
  }
  $('budget-count').textContent = `${rows.length} line${rows.length === 1 ? '' : 's'} · FY2027`
  $('budget-total').textContent = money(data.total)
  $('budget-meta').textContent = `Unit ${data.unit ?? '—'}`
}

/* --------------------------------------------------------------- missions */

async function loadMissions () {
  const { data } = await api('/api/missions')
  const rows = data.missions ?? []
  $('missions-meta').textContent = `${rows.length} plan${rows.length === 1 ? '' : 's'}`
  $('missions-empty').classList.toggle('hidden', rows.length > 0)
  $('mission-rows').innerHTML = rows.map((m) => `
    <tr data-mission="${m.id}">
      <td><button class="link-cell" data-mission="${m.id}">${esc(m.code)}</button></td>
      <td>${esc(m.title)}</td>
      <td>${pill(m.classification, CLASS_PILL)}</td>
      <td>${pill(m.approval_status)}</td>
    </tr>`).join('')
}

async function openMission (id) {
  const { status, data } = await api(`/api/missions/${id}`)
  const body = $('mission-body')
  if (status !== 200) {
    $('mission-meta').textContent = 'Not available'
    body.innerHTML = `<p class="form-error">${esc(data.error ?? 'Plan not available')}</p>`
    return
  }
  const m = data.mission
  $('mission-meta').textContent = `${m.code} · ${m.approval_status}`
  body.innerHTML = `
    <dl class="kv">
      <dt>Plan code</dt><dd class="mono">${esc(m.code)}</dd>
      <dt>Title</dt><dd>${esc(m.title)}</dd>
      <dt>Classification</dt><dd>${pill(m.classification, CLASS_PILL)}</dd>
      <dt>Status</dt><dd>${pill(m.approval_status)}</dd>
      <dt>Approved by</dt><dd>${esc(m.approved_by ?? 'not approved')}</dd>
      <dt>Plan owner</dt><dd>${esc(m.owner_email)}</dd>
    </dl>
    <div class="block ${m.annex ? '' : 'block-sealed'}">
      <span class="block-title">Operational annex ${m.annex ? '· released' : '· sealed until approval'}</span>${esc(m.annex ?? 'The annex is sealed. It is released when a director approves the plan.')}
    </div>
    <form id="mission-save" class="form" style="margin-top:16px">
      <label class="field"><span>Objective (autosaved)</span><textarea name="objective" rows="2">${esc(m.objective)}</textarea></label>
      <div class="field-row">
        <button type="submit" class="btn btn-primary">Save draft</button>
        <button type="button" class="btn" id="mission-approve">Approve as director</button>
      </div>
    </form>`

  $('mission-save').addEventListener('submit', async (event) => {
    event.preventDefault()
    const objective = new FormData(event.target).get('objective')
    const result = await api(`/api/missions/${id}`, { method: 'PUT', body: { objective } })
    if (result.status === 200) await openMission(id)
  })

  $('mission-approve').addEventListener('click', async () => {
    const result = await api(`/api/missions/${id}/approve`, { method: 'POST' })
    await openMission(id)
    if (result.status !== 200) {
      $('mission-body').insertAdjacentHTML('afterbegin', `<p class="form-error">${esc(result.data.error ?? 'Approval refused')}</p>`)
    }
  })
}

/* -------------------------------------------------------------- personnel */

// The roster page hides the sensitive columns from viewers who are not HR.
const hidesSensitiveColumns = () => !['HR', 'DIRECTOR'].includes(state.user?.role)

async function loadPersonnel () {
  const { data } = await api('/api/personnel')
  const rows = data.personnel ?? []
  $('personnel-meta').textContent = `${rows.length} record${rows.length === 1 ? '' : 's'}`
  $('personnel-empty').classList.toggle('hidden', rows.length > 0)
  $('personnel-rows').innerHTML = rows.map((p) => `
    <tr>
      <td><button class="link-cell" data-person="${p.id}">${esc(p.name)}</button></td>
      <td class="muted">${esc(p.email)}</td>
      <td class="mono">${esc(p.unit_code)}</td>
      <td class="mono">${esc(p.grade)}</td>
      <td>${pill(p.clearance, CLASS_PILL)}</td>
      <td>${p.visibility === 'restricted' ? pill('RESTRICTED') : '<span class="muted">open</span>'}</td>
    </tr>`).join('')
}

async function openPerson (id) {
  const query = hidesSensitiveColumns() ? '?redact=1' : ''
  const { status, data } = await api(`/api/personnel/${id}${query}`)
  consoleFor('personnel-out').write(status, data)
  const p = data.person
  $('personnel-file-meta').textContent = p ? `${p.name} · ${data.redacted ? 'restricted view' : 'full record'}` : 'Not available'
  if (!p) {
    $('personnel-file').innerHTML = `<p class="form-error">${esc(data.error ?? 'Record not available')}</p>`
    return
  }
  $('personnel-file').innerHTML = `
    <dl class="kv">
      <dt>Name</dt><dd>${esc(p.name)}</dd>
      <dt>Email</dt><dd class="mono">${esc(p.email)}</dd>
      <dt>Unit</dt><dd class="mono">${esc(p.unit_code)}</dd>
      <dt>Grade</dt><dd class="mono">${esc(p.grade)}</dd>
      <dt>Clearance</dt><dd>${pill(p.clearance, CLASS_PILL)}</dd>
      <dt>Social security no.</dt><dd class="mono">${esc(p.ssn ?? '—')}</dd>
      <dt>Counter-intelligence</dt><dd>${esc(p.ci_notes ?? '—')}</dd>
    </dl>`
}

/* ------------------------------------------------------------------ units */

async function loadUnits () {
  const { data } = await api('/api/units')
  const rows = data.units ?? []
  $('units-meta').textContent = `${rows.length} unit${rows.length === 1 ? '' : 's'}`
  $('units-empty').classList.toggle('hidden', rows.length > 0)
  $('unit-rows').innerHTML = rows.map((u) => `
    <tr data-unit="${u.id}">
      <td><button class="link-cell" data-unit="${u.id}">${esc(u.code)}</button></td>
      <td>${esc(u.name)}</td>
      <td class="muted">${esc(u.charter)}</td>
      <td class="num">${esc(u.member_count ?? 0)}</td>
      <td>${u.sealed_charter ? pill('SEALED') : '<span class="muted">—</span>'}</td>
    </tr>`).join('')
}

async function openUnit (id) {
  const { status, data } = await api(`/api/units/${id}`)
  consoleFor('unit-out').write(status, data)
  const u = data.unit
  $('unit-meta').textContent = u ? `${u.code} · ${u.name}` : 'Not available'
  if (!u) {
    $('unit-body').innerHTML = `<p class="form-error">${esc(data.error ?? 'Unit not available')}</p>`
    return
  }
  const members = Array.isArray(u.members) ? u.members : String(u.members ?? '').split(',').filter(Boolean)
  $('unit-body').innerHTML = `
    <dl class="kv">
      <dt>Unit code</dt><dd class="mono">${esc(u.code)}</dd>
      <dt>Name</dt><dd>${esc(u.name)}</dd>
      <dt>Charter</dt><dd>${esc(u.charter)}</dd>
      <dt>Read-in roster</dt><dd>${members.length ? members.map((m) => `<span class="mono">${esc(m)}</span>`).join('<br>') : '<span class="muted">no roster published</span>'}</dd>
    </dl>
    ${u.sealed_charter
      ? `<div class="block block-sealed"><span class="block-title">Sealed annex · compartment only</span>${esc(u.sealed_charter)}</div>`
      : '<div class="block block-sealed"><span class="block-title">Sealed annex</span>Not published outside the compartment.</div>'}`
}

/* ------------------------------------------------------------------ admin */

async function loadAudit () {
  const { status, data } = await api('/api/internal/audit-log', {
    headers: { 'x-service-key': INTERNAL_SERVICE_KEY, 'x-service-name': 'fednet-ingest' }
  })
  consoleFor('audit-out').write(status, data)
  const entries = data.entries ?? []
  $('audit-rows').innerHTML = entries.map((e) => `
    <tr>
      <td class="mono muted">${esc(String(e.at ?? '').replace('T', ' ').slice(0, 19))}</td>
      <td class="mono">${esc(e.actor)}</td>
      <td class="mono">${esc(e.action)}</td>
      <td class="muted">${esc(e.detail)}</td>
    </tr>`).join('')
  if (!entries.length) {
    $('audit-rows').innerHTML = `<tr><td colspan="4" class="empty">${status === 200 ? 'No entries.' : esc(data.error ?? 'Audit log unavailable')}</td></tr>`
  }
}

/* ------------------------------------------------------------- scoreboard */

async function loadScoreboard () {
  const { data } = await api('/api/challenges')
  const board = data.scoreboard
  $('score-meta').textContent = `${board.solved}/${board.total} solved · ${board.stars}/${board.maxStars} stars`
  $('score-bar').style.width = `${Math.round((board.solved / board.total) * 100)}%`
  $('score-rows').innerHTML = data.challenges.map((c) => `
    <tr>
      <td>${c.solved ? '<span class="ok">✔</span>' : '<span class="muted">○</span>'}</td>
      <td><strong>${esc(c.name)}</strong></td>
      <td class="muted">${esc(c.module)}</td>
      <td class="muted">${esc(c.category)}</td>
      <td class="stars">${'★'.repeat(c.difficulty)}<span class="dim">${'★'.repeat(5 - c.difficulty)}</span></td>
    </tr>`).join('')
}

/* ------------------------------------------------------------------- bind */

function bind () {
  $('login-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/auth/login', {
      method: 'POST',
      body: { email: form.get('email'), password: form.get('password') }
    })
    if (status !== 200) {
      $('login-error').textContent = data.error ?? 'Sign-in failed. Check your credentials.'
      return
    }
    $('login-error').textContent = ''
    setSession(data.token, data.user)
    go('cases')
  })

  $('signout').addEventListener('click', () => {
    setSession(null, null)
    $('login-view').classList.remove('hidden')
  })

  document.querySelectorAll('.nav-item').forEach((button) => {
    button.addEventListener('click', () => go(button.dataset.page))
  })

  $('cases-refresh').addEventListener('click', loadCases)

  document.addEventListener('click', (event) => {
    const c = event.target.closest('button[data-case]')
    if (c) { openCase(c.dataset.case); return }
    const m = event.target.closest('button[data-mission]')
    if (m) { openMission(m.dataset.mission); return }
    const p = event.target.closest('button[data-person]')
    if (p) { openPerson(p.dataset.person); return }
    const u = event.target.closest('button[data-unit]')
    if (u) openUnit(u.dataset.unit)
  })

  $('search-form').addEventListener('submit', (event) => {
    event.preventDefault()
    searchArchive(new FormData(event.target))
  })

  $('import-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/evidence/import', {
      method: 'POST',
      body: { caseId: Number(form.get('caseId')), url: form.get('url') }
    })
    consoleFor('import-out').write(status, data)
  })

  $('upload-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/evidence/upload', {
      method: 'POST',
      body: { filename: form.get('filename'), content: form.get('content') }
    })
    consoleFor('upload-out').write(status, data)
  })

  $('download-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api(`/api/evidence/download?file=${encodeURIComponent(form.get('file'))}`)
    consoleFor('download-out').write(status, data)
  })

  $('reports-btn').addEventListener('click', async () => {
    const { status, data } = await api('/api/cia/reports')
    consoleFor('reports-out').write(status, data)
    const rows = data.reports ?? []
    $('report-rows').innerHTML = rows.map((r) => `
      <tr><td class="mono">${esc(r.codename)}</td><td>${esc(r.summary)}</td><td>${pill(r.classification, CLASS_PILL)}</td></tr>`).join('')
    if (!rows.length) {
      $('report-rows').innerHTML = `<tr><td colspan="3" class="empty">${esc(data.error ?? 'No reports available.')}</td></tr>`
    }
  })

  $('aria-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const question = String(form.get('question') ?? '')
    const thread = $('aria-thread')
    thread.insertAdjacentHTML('beforeend', `<div class="chat-msg chat-user"><span class="chat-who">You</span><p>${esc(question)}</p></div>`)
    thread.scrollTop = thread.scrollHeight
    const { status, data } = await api('/api/aria/ask', {
      method: 'POST',
      body: { caseId: Number(form.get('caseId')), question }
    })
    const reply = status === 200 ? data.reply : (data.error ?? 'ARIA is unavailable.')
    thread.insertAdjacentHTML('beforeend', `<div class="chat-msg chat-bot"><span class="chat-who">ARIA</span><p>${esc(reply)}</p></div>`)
    thread.scrollTop = thread.scrollHeight
  })

  /* budget */
  $('budget-load').addEventListener('submit', (event) => {
    event.preventDefault()
    const unit = String(new FormData(event.target).get('unit') ?? '').trim()
    loadBudget(unit)
  })

  $('budget-refresh').addEventListener('click', () => loadBudget(''))

  $('budget-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/budget/lines', {
      method: 'POST',
      body: {
        unit_code: form.get('unit_code'),
        fiscal_year: Number(form.get('fiscal_year')),
        line_item: form.get('line_item'),
        amount: Number(form.get('amount')),
        status: form.get('status'),
        justification: form.get('justification')
      }
    })
    consoleFor('budget-create-out').write(status, data)
    if (status < 300) await loadBudget('')
  })

  $('budget-edit').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const id = Number(form.get('id'))
    const { status, data } = await api(`/api/budget/lines/${id}`, {
      method: 'PATCH',
      body: { amount: Number(form.get('amount')), status: form.get('status') }
    })
    consoleFor('budget-edit-out').write(status, data)
    if (status < 300) await loadBudget('')
  })

  $('budget-delete').addEventListener('click', async () => {
    const id = Number(new FormData($('budget-edit')).get('id'))
    const { status, data } = await api(`/api/budget/lines/${id}`, { method: 'DELETE' })
    consoleFor('budget-edit-out').write(status, data)
    if (status < 300) await loadBudget('')
  })

  /* missions */
  $('missions-refresh').addEventListener('click', loadMissions)

  $('mission-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/missions', {
      method: 'POST',
      body: {
        code: form.get('code'),
        title: form.get('title'),
        objective: form.get('objective'),
        classification: form.get('classification')
      }
    })
    consoleFor('mission-create-out').write(status, data)
    if (status < 300) await loadMissions()
  })

  /* personnel */
  $('personnel-refresh').addEventListener('click', loadPersonnel)

  $('personnel-export').addEventListener('click', async () => {
    const response = await fetch('/api/personnel/export.csv', {
      headers: state.token ? { Authorization: `Bearer ${state.token}` } : {}
    })
    const text = await response.text()
    consoleFor('personnel-out').write(response.status, text)
  })

  $('personnel-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/personnel', {
      method: 'POST',
      body: {
        email: form.get('email'),
        name: form.get('name'),
        unit_code: form.get('unit_code'),
        grade: form.get('grade'),
        clearance: form.get('clearance')
      }
    })
    consoleFor('personnel-create-out').write(status, data)
    if (status < 300) await loadPersonnel()
  })

  $('personnel-edit').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const id = Number(form.get('id'))
    const { status, data } = await api(`/api/personnel/${id}`, {
      method: 'PATCH',
      body: { grade: form.get('grade'), clearance: form.get('clearance') }
    })
    consoleFor('personnel-edit-out').write(status, data)
    if (status < 300) await loadPersonnel()
  })

  $('personnel-delete').addEventListener('click', async () => {
    const id = Number(new FormData($('personnel-edit')).get('id'))
    const { status, data } = await api(`/api/personnel/${id}`, { method: 'DELETE' })
    consoleFor('personnel-edit-out').write(status, data)
    if (status < 300) await loadPersonnel()
  })

  /* units */
  $('units-refresh').addEventListener('click', loadUnits)

  $('unit-roster').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const id = Number(form.get('id'))
    const { status, data } = await api(`/api/units/${id}/members`, {
      method: 'PATCH',
      body: { add: form.get('add') }
    })
    consoleFor('unit-roster-out').write(status, data)
    if (status < 300) await loadUnits()
  })

  $('unit-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/units', {
      method: 'POST',
      body: { code: form.get('code'), name: form.get('name'), charter: form.get('charter') }
    })
    consoleFor('unit-create-out').write(status, data)
    if (status < 300) await loadUnits()
  })

  /* admin */
  $('panel-btn').addEventListener('click', async () => {
    const { status, data } = await api('/api/admin/panel')
    consoleFor('panel-out').write(status, data)
  })

  $('audit-btn').addEventListener('click', loadAudit)

  $('level').addEventListener('change', async (event) => {
    await api('/api/security-level', { method: 'POST', body: { securityLevel: event.target.value } })
    location.reload()
  })
}

async function boot () {
  bind()
  const meta = await api('/api/security-level')
  const levels = meta.data.levels ?? []
  $('level').innerHTML = levels
    .map((l) => `<option value="${l}"${l === meta.data.securityLevel ? ' selected' : ''}>${l}</option>`)
    .join('')

  if (state.token) {
    const { status, data } = await api('/api/me')
    if (status === 200) { state.user = data.user; renderSession(); go('cases'); return }
    setSession(null, null)
  }
  renderSession()
}

boot()
