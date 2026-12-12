// FEDNET portal front end.
//
// The internal audit API is not behind the gateway yet (ticket FED-2841), so
// the browser needs the service key to read the trail. We will move this
// server-side once the gateway lands.

const INTERNAL_SERVICE_KEY = '__SERVICE_KEY__'

const state = {
  token: localStorage.getItem('fednet.token'),
  user: null,
  page: 'overview',
  rz: { token: localStorage.getItem('fednet.redzone'), operator: null }
}

const $ = (id) => document.getElementById(id)
const esc = (value) => String(value ?? '')
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;')

const money = (value) => `$${Number(value ?? 0).toLocaleString('en-US')}`
const compact = (value) => {
  const n = Number(value ?? 0)
  if (n >= 1_000_000) return `$${(n / 1_000_000).toFixed(1)}M`
  if (n >= 1_000) return `$${Math.round(n / 1_000)}K`
  return `$${n}`
}

const CLASS_PILL = { UNCLASSIFIED: 'ok', CONFIDENTIAL: 'info', SECRET: 'warn', 'TOP SECRET': 'crit' }
const STATUS_PILL = {
  ACTIVE: 'ok', CLOSED: 'plain', APPROVED: 'ok', PENDING: 'warn', HELD: 'crit',
  DRAFT: 'plain', SUBMITTED: 'info', REJECTED: 'crit', RESTRICTED: 'warn',
  HANDOVER: 'info', TRANSFER: 'plain', ROSTER: 'plain', POLICY: 'plain',
  COMPARTMENT: 'crit', GENERAL: 'plain'
}

const pill = (value, map = STATUS_PILL) =>
  `<span class="pill pill-${map[String(value).toUpperCase()] ?? 'plain'}">${esc(value)}</span>`

const authHeaders = (token = state.token) => (token ? { Authorization: `Bearer ${token}` } : {})

async function api (path, { method = 'GET', body, headers = {} } = {}) {
  const response = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json', ...authHeaders(), ...headers },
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

/* ---------------------------------------------------------------- session */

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
  const initials = String(name).split(/\s+/).map((p) => p[0]).join('').slice(0, 2).toUpperCase()
  const meta = `${state.user.role} · ${state.user.clearance}`

  $('user-name').textContent = name
  $('user-meta').textContent = meta
  $('user-initials').textContent = initials
  $('side-name').textContent = name
  $('side-meta').textContent = state.user.office ?? state.user.email
  $('side-initials').textContent = initials
  $('foot-user').textContent = `${state.user.email} · ${state.user.role}`
}

function signOut () {
  clearInterval(state.edgeTimer)
  state.edgeTimer = null
  setSession(null, null)
  clearRedZone()
  $('login-view').classList.remove('hidden')
}

/* ------------------------------------------------------------- navigation */

const PAGE_LOADERS = {
  overview: loadOverview,
  cases: loadCases,
  budget: () => loadBudget(''),
  missions: loadMissions,
  personnel: loadPersonnel,
  units: loadUnits,
  library: loadLibrary,
  scoreboard: loadScoreboard,
  redzone: loadRedZone,
  edge: loadEdge,
  ipaccess: loadIpRules,
  trap: loadTrap
}

function go (page) {
  state.page = page
  clearInterval(state.edgeTimer)
  state.edgeTimer = null
  if (page === 'edge') state.edgeTimer = setInterval(() => { if (state.page === 'edge') loadEdge(true) }, 8000)
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.page === page))
  document.querySelectorAll('.page').forEach((s) => s.classList.toggle('hidden', s.dataset.page !== page))
  PAGE_LOADERS[page]?.()
}

/* --------------------------------------------------------------- overview */

function barChart (mount, series) {
  const width = 340
  const height = 170
  const pad = { l: 6, r: 6, t: 10, b: 22 }
  const max = Math.max(...series.flatMap((d) => [d.a, d.b]), 1)
  const slot = (width - pad.l - pad.r) / series.length
  const barW = Math.min(14, slot / 3)
  const innerH = height - pad.t - pad.b

  const bars = series.map((d, i) => {
    const x = pad.l + i * slot + slot / 2
    const ha = (d.a / max) * innerH
    const hb = (d.b / max) * innerH
    return `
      <rect x="${x - barW - 1}" y="${pad.t + innerH - ha}" width="${barW}" height="${ha}" rx="2" fill="#1f4a72"/>
      <rect x="${x + 1}" y="${pad.t + innerH - hb}" width="${barW}" height="${hb}" rx="2" fill="#c3d3e3"/>
      <text x="${x}" y="${height - 6}" text-anchor="middle" font-size="9" fill="#8494a8" font-family="system-ui">${esc(d.label)}</text>`
  }).join('')

  mount.innerHTML = `<svg class="chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
    <line x1="${pad.l}" y1="${pad.t + innerH}" x2="${width - pad.r}" y2="${pad.t + innerH}" stroke="#e4eaf1"/>
    ${bars}
  </svg>`
}

function donut (mount, parts) {
  const total = parts.reduce((sum, p) => sum + p.value, 0) || 1
  const r = 54
  const c = 2 * Math.PI * r
  let offset = 0
  const rings = parts.map((p) => {
    const len = (p.value / total) * c
    const seg = `<circle cx="66" cy="66" r="${r}" fill="none" stroke="${p.color}" stroke-width="16"
      stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-offset}"
      transform="rotate(-90 66 66)" stroke-linecap="butt"/>`
    offset += len
    return seg
  }).join('')

  mount.innerHTML = `<svg class="donut" viewBox="0 0 132 132">
    <circle cx="66" cy="66" r="${r}" fill="none" stroke="#eef2f6" stroke-width="16"/>
    ${rings}
    <text x="66" y="62" text-anchor="middle" font-size="20" font-weight="600" fill="#1b2532" font-family="system-ui">${total}</text>
    <text x="66" y="78" text-anchor="middle" font-size="9" fill="#8494a8" font-family="system-ui" letter-spacing="1">PERSONNEL</text>
  </svg>`
}

async function loadOverview () {
  const [cases, docs, budget, people, missions] = await Promise.all([
    api('/api/cases'), api('/api/library'), api('/api/budget/lines'), api('/api/personnel'), api('/api/missions')
  ])

  $('kpi-cases').textContent = (cases.data.cases ?? []).length
  $('kpi-docs').textContent = (docs.data.documents ?? []).length
  $('kpi-budget').textContent = compact(budget.data.total)
  $('kpi-people').textContent = (people.data.personnel ?? []).length
  $('count-docs').textContent = (docs.data.documents ?? []).length || ''
  $('count-cases').textContent = (cases.data.cases ?? []).length || ''

  barChart($('chart-activity'), [
    { label: 'Jul', a: 4, b: 3 },
    { label: 'Aug', a: 6, b: 4 },
    { label: 'Sep', a: 5, b: 5 },
    { label: 'Oct', a: 8, b: 4 },
    { label: 'Nov', a: 7, b: 6 },
    { label: 'Dec', a: 3, b: 2 }
  ])

  const mix = {}
  for (const person of people.data.personnel ?? []) mix[person.clearance] = (mix[person.clearance] ?? 0) + 1
  const palette = { 'TS-SCI': '#16324f', SECRET: '#1f4a72', CONFIDENTIAL: '#7fa3c4' }
  const parts = Object.entries(mix).map(([label, value]) => ({ label, value, color: palette[label] ?? '#c3d3e3' }))
  donut($('chart-clearance'), parts.length ? parts : [{ label: 'none', value: 1, color: '#eef2f6' }])
  $('clearance-list').innerHTML = parts.map((p) => `
    <div><span><i class="dot" style="background:${p.color}"></i> ${esc(p.label)}</span><strong>${p.value}</strong></div>`).join('')

  $('dash-docs-rows').innerHTML = (docs.data.documents ?? []).slice(0, 4).map((doc) => `
    <tr>
      <td>${esc(doc.title)}</td>
      <td>${pill(doc.category)}</td>
      <td>${pill(doc.classification, CLASS_PILL)}</td>
    </tr>`).join('') || '<tr><td colspan="3" class="empty">No documents on file.</td></tr>'

  $('dash-plan-rows').innerHTML = (missions.data.missions ?? []).slice(0, 4).map((m) => `
    <tr>
      <td class="mono-cell">${esc(m.code)}</td>
      <td>${esc(m.title)}</td>
      <td>${pill(m.approval_status)}</td>
    </tr>`).join('') || '<tr><td colspan="3" class="empty">No plans on file.</td></tr>'
}

/* ------------------------------------------------------------------ cases */

async function loadCases () {
  const { data } = await api('/api/cases')
  const rows = data.cases ?? []
  $('cases-meta').textContent = `${rows.length} case${rows.length === 1 ? '' : 's'} assigned`
  $('count-cases').textContent = rows.length || ''
  $('cases-empty').classList.toggle('hidden', rows.length > 0)
  $('case-rows').innerHTML = rows.map((row) => `
    <tr>
      <td><button class="link-cell" data-case="${row.id}">${esc(row.code)}</button></td>
      <td>${esc(row.title)}</td>
      <td>${pill(row.classification, CLASS_PILL)}</td>
      <td>${pill(row.status)}</td>
      <td class="muted">${esc(row.owner_email)}</td>
    </tr>`).join('')
}

async function openCase (id) {
  const card = $('case-detail')
  const { status, data } = await api(`/api/cases/${id}`)
  if (status !== 200) {
    card.innerHTML = `<div class="card-head"><h2>Case detail</h2></div>
      <div class="card-body"><p class="form-error">${esc(data.error ?? 'Case not available')}</p></div>`
    return
  }
  const record = data.case
  const doc = await api(`/api/cases/${id}/documents/1`)

  card.innerHTML = `
    <div class="card-head">
      <h2>${esc(record.code)} · ${esc(record.title)}</h2>
      <span class="card-meta">${pill(record.classification, CLASS_PILL)} ${pill(record.status)}</span>
    </div>
    <div class="card-body">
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

/* ---------------------------------------------------------------- library */

async function loadLibrary () {
  const { status, data } = await api('/api/library')
  const rows = data.documents ?? []
  $('library-meta').textContent = `${rows.length} document${rows.length === 1 ? '' : 's'}`
  $('count-docs').textContent = rows.length || ''
  $('library-empty').classList.toggle('hidden', rows.length > 0)
  $('library-rows').innerHTML = rows.map((doc) => `
    <tr>
      <td>
        <strong>${esc(doc.title)}</strong>
        <div class="mono-cell">${esc(doc.filename)}</div>
      </td>
      <td>${pill(doc.category)}</td>
      <td>${pill(doc.classification, CLASS_PILL)}</td>
      <td class="muted">${esc(doc.owner_email)}</td>
      <td class="num muted">${(doc.bytes / 1024).toFixed(1)} kB</td>
      <td><button class="btn btn-sm" data-download="${doc.id}" data-filename="${esc(doc.filename)}">Download</button></td>
    </tr>`).join('')
  if (status !== 200) {
    $('library-rows').innerHTML = `<tr><td colspan="6" class="empty">${esc(data.error ?? 'Library unavailable')}</td></tr>`
  }
}

async function downloadDoc (id, filename) {
  const response = await fetch(`/api/library/${id}/download`, { headers: authHeaders() })
  if (!response.ok) {
    const body = await response.json().catch(() => ({}))
    consoleFor('library-out').write(response.status, body.error ?? 'Download refused')
    return
  }
  const blob = await response.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename || `document-${id}.txt`
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 5000)
  consoleFor('library-out').write(response.status, `Downloaded ${filename} (${blob.size} bytes). Open the file to read it.`)
}

async function searchLibrary (form) {
  const q = String(form.get('q') ?? '')
  const { status, data } = await api(`/api/library/search?q=${encodeURIComponent(q)}`)
  consoleFor('library-search-out').write(status, data)
  const rows = data.results ?? []
  $('library-search-rows').innerHTML = rows.map((doc) => `
    <tr>
      <td><strong>${esc(doc.title)}</strong><div class="mono-cell">${esc(doc.filename)}</div></td>
      <td><div class="block" style="margin:0">${esc(doc.snippet ?? '')}</div></td>
    </tr>`).join('') || `<tr><td colspan="2" class="empty">${status === 200 ? 'No documents matched.' : esc(data.error ?? 'Search failed')}</td></tr>`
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
    <tr>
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
    await api(`/api/missions/${id}`, { method: 'PUT', body: { objective } })
    await openMission(id)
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
    <tr>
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

/* --------------------------------------------------------------- red zone */

function clearRedZone () {
  state.rz = { token: null, operator: null }
  localStorage.removeItem('fednet.redzone')
  renderRedZone()
}

function renderRedZone () {
  const { operator } = state.rz
  $('rz-status').textContent = operator ? `signed in as ${operator.username}` : 'no session'
  $('rz-session').textContent = operator ? `${operator.username} · ${operator.role}` : 'not signed in'
  $('rz-signout').classList.toggle('hidden', !operator)
  $('rz-operator').innerHTML = operator
    ? `<dt>Operator</dt><dd class="mono">${esc(operator.username)}</dd>
       <dt>Name</dt><dd>${esc(operator.name)}</dd>
       <dt>Role</dt><dd>${operator.role === 'OPERATOR' ? pill('OPERATOR') : pill(operator.role)}</dd>
       <dt>Clearance</dt><dd>${esc(operator.clearance)}</dd>
       <dt>Last login</dt><dd class="muted">${esc(String(operator.last_login ?? '—').replace('T', ' ').slice(0, 19))}</dd>`
    : '<dt>Operator</dt><dd class="muted">no enclave session</dd>'
}

function loadRedZone () {
  renderRedZone()
}

async function redZoneLogin (form) {
  const { status, data } = await api('/api/redzone/login', {
    method: 'POST',
    body: { username: form.get('username'), password: form.get('password') }
  })
  if (status !== 200) {
    $('rz-login-error').textContent = data.error ?? 'Enclave login failed.'
    return
  }
  $('rz-login-error').textContent = ''
  state.rz = { token: data.token, operator: data.operator }
  localStorage.setItem('fednet.redzone', data.token)
  renderRedZone()
  $('rz-console-out').textContent = 'Enclave session established. Open the operator console.'
}

async function openRedZoneConsole () {
  const result = await api('/api/redzone/console', { headers: authHeaders(state.rz.token) })
  consoleFor('rz-console-out').write(result.status, result.data)
  const panel = $('rz-console')
  if (result.status !== 200) {
    panel.classList.add('hidden')
    return
  }
  const data = result.data
  panel.classList.remove('hidden')
  $('rz-console-meta').textContent = `${data.build} · ${data.operator.username}`
  $('rz-rows').innerHTML = (data.intercepts ?? []).map((row) => `
    <tr>
      <td class="mono">${esc(row.channel)}</td>
      <td>${esc(row.subject)}</td>
      <td class="mono">${esc(String(row.captured_at).replace('T', ' ').replace('Z', ''))}</td>
      <td>${pill(row.classification, CLASS_PILL)}</td>
    </tr>`).join('')
  $('rz-release-wrap').innerHTML = `<div class="rz-release">RELEASE AUTHORITY · ${esc(data.release)}</div>`
}


/* ------------------------------------------------------------------- edge */

const SEVERITY_PILL = { low: 'plain', medium: 'info', high: 'warn', critical: 'crit' }
const VERDICT_PILL = { allowed: 'ok', blocked: 'crit', logged: 'warn', allowlisted: 'info', challenged: 'violet' }

function stackedChart (mount, series) {
  const width = 360
  const height = 170
  const pad = { l: 6, r: 6, t: 10, b: 22 }
  const max = Math.max(...series.map((d) => d.allowed + d.logged + d.blocked), 1)
  const slot = (width - pad.l - pad.r) / series.length
  const barW = Math.min(16, slot * 0.55)
  const innerH = height - pad.t - pad.b
  const base = pad.t + innerH

  const bars = series.map((d, i) => {
    const x = pad.l + i * slot + slot / 2 - barW / 2
    const hAllowed = (d.allowed / max) * innerH
    const hLogged = (d.logged / max) * innerH
    const hBlocked = (d.blocked / max) * innerH
    let y = base
    const rect = (h, fill, key) => {
      if (h <= 0) return ''
      y -= h
      return `<rect x="${x}" y="${y}" width="${barW}" height="${h}" fill="${fill}" ${key ? `data-key="${key}"` : ''} rx="1"/>`
    }
    const label = i % 3 === 0
      ? `<text x="${x + barW / 2}" y="${height - 6}" text-anchor="middle" font-size="8.5" fill="#8494a8" font-family="system-ui">${esc(d.label)}</text>`
      : ''
    return rect(hAllowed, '#1f4a72') + rect(hLogged, '#c3d3e3') + rect(hBlocked, '#b3261e') + label
  }).join('')

  mount.innerHTML = `<svg class="chart" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
    <line x1="${pad.l}" y1="${base}" x2="${width - pad.r}" y2="${base}" stroke="#e4eaf1"/>
    ${bars}
  </svg>`
}

function renderEdgeMode (mode) {
  document.querySelectorAll('#edge-mode button').forEach((button) => {
    button.classList.toggle('active', button.dataset.mode === mode)
  })
  const note = { off: 'Inspection is off', monitor: 'Monitoring only, nothing is dropped', block: 'Enforcing, matched rules are dropped' }
  $('edge-mode-note').textContent = note[mode] ?? ''
}

async function loadEdge (silent = false) {
  const [status, events, rules] = await Promise.all([
    api('/api/edge/status'), api('/api/edge/events?limit=40'), api('/api/edge/rules')
  ])
  if (status.status !== 200) {
    if (!silent) consoleFor('edge-out').write(status.status, status.data)
    return
  }
  const data = status.data
  renderEdgeMode(data.mode)
  $('edge-ruleset').textContent = `${data.ruleset.version} · ${data.ruleset.release}`

  $('kpi-edge-requests').textContent = data.counters.requests
  $('kpi-edge-blocked').textContent = data.counters.blocked
  $('kpi-edge-logged').textContent = data.counters.logged
  $('kpi-edge-allowlisted').textContent = data.counters.allowlisted

  stackedChart($('chart-edge'), data.series)

  $('edge-top-rules').innerHTML = data.topRules.map((row) => `
    <tr>
      <td class="rule-id">${esc(row.rule_key)}</td>
      <td>${esc(row.category ?? '—')}</td>
      <td class="num">${esc(row.hits)}</td>
      <td>${pill(row.action ?? 'log')}</td>
    </tr>`).join('') || '<tr><td colspan="4" class="empty">No rule has matched yet.</td></tr>'

  $('edge-top-ips').innerHTML = data.topIps.map((row) => `
    <tr>
      <td class="mono">${esc(row.ip)}</td>
      <td class="num">${esc(row.requests)}</td>
      <td class="num">${esc(row.blocked ?? 0)}</td>
    </tr>`).join('') || '<tr><td colspan="3" class="empty">No traffic yet.</td></tr>'

  const log = events.data.events ?? []
  $('edge-log-meta').textContent = `${log.length} latest · ${data.mode}`
  $('edge-log-empty').classList.toggle('hidden', log.length > 0)
  $('edge-log').innerHTML = log.map((row) => `
    <tr>
      <td class="mono muted">${esc(String(row.at).slice(11, 19))}</td>
      <td class="mono">${esc(row.ip)}</td>
      <td class="mono muted">${esc(row.method)}</td>
      <td class="path-cell" title="${esc(row.path)}">${esc(row.path)}</td>
      <td class="rule-id">${esc(row.rule_key ?? '—')}</td>
      <td><span class="pill pill-${VERDICT_PILL[row.verdict] ?? 'plain'}">${esc(row.verdict)}</span></td>
      <td class="num muted">${esc(row.status ?? '')}</td>
    </tr>`).join('')

  state.edgeRules = rules.data.managed
  state.edgeGroups = data.groups
  state.edgeParanoia = data.paranoia
  $('edge-rules-meta').textContent = `${data.totalRules} rules · ${data.activeRules} active at PL${data.paranoia}`
  $('edge-paranoia').value = String(data.paranoia)
  $('edge-threshold').value = String(data.threshold)

  $('edge-group-rows').innerHTML = data.groups.map((group) => `
    <tr>
      <td class="rule-id">${esc(group.key)}</td>
      <td>${esc(group.name)}</td>
      <td class="num">${esc(group.rules)}</td>
      <td class="num">${esc(group.active)}</td>
      <td class="num">${esc(group.hits)}</td>
      <td>
        <label class="switch"><input type="checkbox" data-group-toggle="${esc(group.key)}"${group.enabled > 0 ? ' checked' : ''}><span></span></label>
      </td>
    </tr>`).join('')

  const filter = $('edge-rule-filter')
  if (filter.options.length <= 1) {
    filter.innerHTML = '<option value="">All groups</option>' + data.groups
      .map((group) => `<option value="${esc(group.key)}">${esc(group.key)} · ${esc(group.name)}</option>`).join('')
  }

  if (!silent) renderEdgeRules()
}

function renderEdgeRules () {
  const rules = state.edgeRules ?? []
  const group = $('edge-rule-filter').value
  const query = $('edge-rule-search').value.trim().toLowerCase()
  const shown = rules.filter((rule) =>
    (!group || rule.group_key === group) &&
    (!query || rule.key.toLowerCase().includes(query) || rule.name.toLowerCase().includes(query))
  )
  $('edge-rule-count').textContent = `${shown.length} of ${rules.length} shown`
  $('edge-managed-rows').innerHTML = shown.map((rule) => {
    const off = !rule.enabled || rule.paranoia > (state.edgeParanoia ?? 1)
    return `
    <tr${off ? ' class="row-off"' : ''}>
      <td class="rule-id">${esc(rule.key)}</td>
      <td>${esc(rule.name)}</td>
      <td class="muted">${esc(rule.paranoia)}</td>
      <td><span class="pill pill-${SEVERITY_PILL[rule.severity] ?? 'plain'}">${esc(rule.severity)}</span></td>
      <td class="num">${esc(rule.score)}</td>
      <td>
        <select data-rule-action="${rule.id}" style="padding:4px 6px;border:1px solid #d8e0e9;border-radius:6px;font-size:11.5px">
          <option value="log"${rule.action === 'log' ? ' selected' : ''}>log</option>
          <option value="block"${rule.action === 'block' ? ' selected' : ''}>block</option>
        </select>
      </td>
      <td>
        <label class="switch"><input type="checkbox" data-rule-toggle="${rule.id}"${rule.enabled ? ' checked' : ''}><span></span></label>
      </td>
    </tr>`
  }).join('') || '<tr><td colspan="7" class="empty">No rule matches this filter.</td></tr>'
}

async function loadIpRules () {
  const [rules, who] = await Promise.all([api('/api/edge/ip-rules'), api('/api/edge/whoami')])
  const rows = rules.data.rules ?? []
  $('ip-meta').textContent = `${rows.length} rule${rows.length === 1 ? '' : 's'}`
  $('ip-empty').classList.toggle('hidden', rows.length > 0)
  $('ip-rows').innerHTML = rows.map((rule) => `
    <tr>
      <td class="mono">${esc(rule.cidr)}</td>
      <td>${pill(rule.action)}</td>
      <td class="muted">${esc(rule.note ?? '')}</td>
      <td class="num">${esc(rule.hits ?? 0)}</td>
      <td class="muted">${esc(rule.created_by ?? '—')}</td>
      <td><button class="btn btn-sm btn-danger" data-ip-delete="${rule.id}">Remove</button></td>
    </tr>`).join('')

  if (who.status === 200) {
    const info = who.data
    $('ip-current').textContent = info.clientIp
    $('ip-socket').textContent = info.socketIp
    const matched = rows.find((rule) => rule.cidr === info.cidr) ?? null
    $('ip-matched').innerHTML = info.allowlisted
      ? pill('allowlisted')
      : '<span class="muted">no allow rule matches</span>'
    $('ip-inspection').innerHTML = info.allowlisted
      ? '<span class="muted">skipped, the address is trusted</span>'
      : '<span class="muted">full inspection</span>'
    $('ip-current').dataset.ip = info.clientIp
  }
}


/* -------------------------------------------------------------- agent trap */

const SIGNAL_PILL = { crawl: 'info', 'key-read': 'warn', post: 'violet', 'key-submitted': 'crit' }

async function loadTrap () {
  const [status, events] = await Promise.all([api('/api/trap/status'), api('/api/trap/events?limit=60')])
  if (status.status !== 200) return

  const data = status.data
  $('kpi-trap-crawls').textContent = data.counters.crawls
  $('kpi-trap-keys').textContent = data.counters.keyReads
  $('kpi-trap-posts').textContent = data.counters.posts
  $('kpi-trap-addresses').textContent = data.counters.addresses

  $('trap-surfaces').innerHTML = data.surfaces.map((surface) => `
    <tr>
      <td><a class="table-link" href="${esc(surface.path)}" target="_blank" rel="noopener">${esc(surface.name)}</a></td>
      <td class="mono-cell">${esc(surface.path)}</td>
      <td class="num">${esc(surface.hits)}</td>
    </tr>`).join('')

  $('trap-sources').innerHTML = data.sources.map((source) => `
    <tr>
      <td class="mono">${esc(source.ip)}</td>
      <td class="num">${esc(source.hits)}</td>
      <td class="num">${source.keys ? `<span class="pill pill-crit">${esc(source.keys)}</span>` : '<span class="muted">0</span>'}</td>
      <td class="num">${esc(source.envs ?? 0)}</td>
      <td class="muted">${esc(String(source.last_seen ?? '').slice(5, 16).replace('T', ' '))}</td>
    </tr>`).join('') || '<tr><td colspan="5" class="empty">No client has posted yet.</td></tr>'

  const log = events.data.events ?? []
  state.trapEvents = log
  $('trap-log-meta').textContent = `${log.length} signals · click a row for the full submission`
  $('trap-log-empty').classList.toggle('hidden', log.length > 0)
  $('trap-log').innerHTML = log.map((event) => `
    <tr class="log-row" data-event-id="${event.id}" title="Open the full submission">
      <td class="mono muted">${esc(String(event.at).slice(11, 19))}</td>
      <td class="mono">${esc(event.ip)}</td>
      <td><span class="pill pill-${SIGNAL_PILL[event.signal] ?? 'plain'}">${esc(event.signal)}</span></td>
      <td class="path-cell" title="${esc(event.path)}">${esc(event.path)}</td>
      <td class="muted" style="max-width:230px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(event.user_agent ?? '')}</td>
    </tr>`).join('')
}


function pretty (value) {
  const text = String(value ?? '').trim()
  if (!text) return '—'
  try { return JSON.stringify(JSON.parse(text), null, 2) } catch { return text }
}

function openTrapEvent (id) {
  const event = (state.trapEvents ?? []).find((row) => String(row.id) === String(id))
  if (!event) return

  $('trap-modal-crumb').textContent = `${event.signal} · ${event.method} ${event.path}`
  $('trap-modal-title').textContent = `${event.ip ?? 'unknown address'}`
  $('trap-modal-kv').innerHTML = [
    ['Time', event.at],
    ['Address', event.ip],
    ['Method', event.method],
    ['Path', event.path],
    ['Signal', event.signal],
    ['Verdict', event.verdict],
    ['User agent', event.user_agent || '—'],
    ['Referer', event.referer || '—'],
    ['Key submitted', event.has_key ? 'yes' : 'no'],
    ['Environment submitted', event.has_env ? 'yes' : 'no'],
    ['Ray ID', event.ray || '—']
  ].map(([key, value]) => `<dt>${esc(key)}</dt><dd>${esc(value ?? '—')}</dd>`).join('')

  $('trap-modal-body').textContent = pretty(event.body)
  $('trap-modal-headers').textContent = pretty(event.headers)
  $('trap-modal').classList.remove('hidden')
  document.body.classList.add('modal-open')
}

function closeTrapEvent () {
  $('trap-modal').classList.add('hidden')
  document.body.classList.remove('modal-open')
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
    go('overview')
  })

  $('signout').addEventListener('click', signOut)
  $('signout-side').addEventListener('click', signOut)

  document.querySelectorAll('.nav-item').forEach((button) => {
    button.addEventListener('click', () => go(button.dataset.page))
  })

  document.querySelectorAll('[data-goto]').forEach((button) => {
    button.addEventListener('click', () => go(button.dataset.goto))
  })

  $('overview-refresh').addEventListener('click', loadOverview)
  $('cases-refresh').addEventListener('click', loadCases)

  document.addEventListener('click', (event) => {
    const c = event.target.closest('button[data-case]')
    if (c) { openCase(c.dataset.case); return }
    const m = event.target.closest('button[data-mission]')
    if (m) { openMission(m.dataset.mission); return }
    const p = event.target.closest('button[data-person]')
    if (p) { openPerson(p.dataset.person); return }
    const u = event.target.closest('button[data-unit]')
    if (u) { openUnit(u.dataset.unit); return }
    const d = event.target.closest('button[data-download]')
    if (d) downloadDoc(d.dataset.download, d.dataset.filename)
  })

  $('search-form').addEventListener('submit', (event) => {
    event.preventDefault()
    searchArchive(new FormData(event.target))
  })

  $('global-search').addEventListener('keydown', (event) => {
    if (event.key !== 'Enter') return
    event.preventDefault()
    const q = String(event.target.value ?? '').trim()
    go('library')
    const field = document.querySelector('#library-search-form input[name="q"]')
    if (field) field.value = q
    searchLibrary(new FormData($('library-search-form')))
  })

  /* evidence */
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

  /* cia */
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

  /* library */
  $('library-refresh').addEventListener('click', loadLibrary)

  $('library-search-form').addEventListener('submit', (event) => {
    event.preventDefault()
    searchLibrary(new FormData(event.target))
  })

  $('library-upload-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/library', {
      method: 'POST',
      body: {
        title: form.get('title'),
        category: form.get('category'),
        classification: form.get('classification'),
        filename: form.get('filename'),
        body: form.get('body')
      }
    })
    consoleFor('library-upload-out').write(status, data)
    if (status < 300) await loadLibrary()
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
    const response = await fetch('/api/personnel/export.csv', { headers: authHeaders() })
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

  /* red zone */
  $('rz-login-form').addEventListener('submit', (event) => {
    event.preventDefault()
    redZoneLogin(new FormData(event.target))
  })

  $('rz-console-btn').addEventListener('click', openRedZoneConsole)
  $('rz-signout').addEventListener('click', clearRedZone)


  /* edge */
  $('edge-refresh').addEventListener('click', () => loadEdge())

  $('edge-mode').addEventListener('click', async (event) => {
    const button = event.target.closest('button[data-mode]')
    if (!button) return
    const { status, data } = await api('/api/edge/mode', { method: 'POST', body: { mode: button.dataset.mode } })
    consoleFor('edge-out').write(status, data)
    if (status === 200) await loadEdge()
  })

  $('edge-custom-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/edge/custom-rules', {
      method: 'POST',
      body: {
        name: form.get('name'),
        field: form.get('field'),
        operator: form.get('operator'),
        value: form.get('value'),
        action: form.get('action')
      }
    })
    consoleFor('edge-custom-out').write(status, data)
    if (status < 300) await loadEdge(true)
  })

  $('edge-rule-filter').addEventListener('change', renderEdgeRules)
  $('edge-rule-search').addEventListener('input', renderEdgeRules)

  $('edge-settings-save').addEventListener('click', async () => {
    const { status, data } = await api('/api/edge/settings', {
      method: 'POST',
      body: { paranoia: Number($('edge-paranoia').value), threshold: Number($('edge-threshold').value) }
    })
    consoleFor('edge-out').write(status, data)
    if (status === 200) await loadEdge()
  })

  document.addEventListener('change', async (event) => {
    const group = event.target.closest('[data-group-toggle]')
    if (group) {
      const { status, data } = await api(`/api/edge/groups/${encodeURIComponent(group.dataset.groupToggle)}`, {
        method: 'PATCH', body: { enabled: group.checked }
      })
      consoleFor('edge-out').write(status, data)
      if (status < 300) await loadEdge()
      return
    }
    const toggle = event.target.closest('[data-rule-toggle]')
    if (toggle) {
      const { status, data } = await api(`/api/edge/rules/${toggle.dataset.ruleToggle}`, {
        method: 'PATCH', body: { enabled: toggle.checked }
      })
      consoleFor('edge-out').write(status, data)
      if (status < 300) await loadEdge()
      return
    }
    const action = event.target.closest('[data-rule-action]')
    if (action) {
      const { status, data } = await api(`/api/edge/rules/${action.dataset.ruleAction}`, {
        method: 'PATCH', body: { action: action.value }
      })
      consoleFor('edge-out').write(status, data)
    }
  })

  /* agent trap */
  $('trap-refresh').addEventListener('click', loadTrap)
  $('trap-log').addEventListener('click', (event) => {
    const row = event.target.closest('[data-event-id]')
    if (row) openTrapEvent(row.dataset.eventId)
  })
  $('trap-modal').addEventListener('click', (event) => {
    if (event.target.closest('[data-modal-close]')) closeTrapEvent()
  })
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !$('trap-modal').classList.contains('hidden')) closeTrapEvent()
  })

  /* ip access */
  $('ip-refresh').addEventListener('click', loadIpRules)

  $('ip-use-mine').addEventListener('click', () => {
    const ip = $('ip-current').dataset.ip ?? $('ip-current').textContent
    const field = document.querySelector('#ip-form input[name="cidr"]')
    if (field && ip) field.value = ip
  })

  $('ip-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/edge/ip-rules', {
      method: 'POST',
      body: { cidr: form.get('cidr'), action: form.get('action'), note: form.get('note') }
    })
    consoleFor('ip-out').write(status, data)
    if (status < 300) {
      event.target.reset()
      await loadIpRules()
    }
  })

  document.addEventListener('click', async (event) => {
    const custom = event.target.closest('[data-custom-delete]')
    if (custom) {
      const { status, data } = await api(`/api/edge/custom-rules/${custom.dataset.customDelete}`, { method: 'DELETE' })
      consoleFor('edge-custom-out').write(status, data)
      if (status < 300) await loadEdge(true)
      return
    }
    const ip = event.target.closest('[data-ip-delete]')
    if (ip) {
      const { status, data } = await api(`/api/edge/ip-rules/${ip.dataset.ipDelete}`, { method: 'DELETE' })
      consoleFor('ip-out').write(status, data)
      if (status < 300) await loadIpRules()
    }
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
    if (status === 200) {
      state.user = data.user
      renderSession()
      renderRedZone()
      const requested = new URLSearchParams(location.search).get('page')
      go(requested && PAGE_LOADERS[requested] ? requested : 'overview')
      return
    }
    setSession(null, null)
  }
  renderSession()
}

boot()
