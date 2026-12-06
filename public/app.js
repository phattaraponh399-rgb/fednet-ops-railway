// FEDNET portal frontend. Started as a prototype, shipped as-is.
//
// The internal audit API is not behind the gateway yet (ticket FED-2841), so
// the browser needs the service key to read the trail. We will move this
// server-side once the gateway lands.

const INTERNAL_SERVICE_KEY = '__SERVICE_KEY__'

const state = { token: localStorage.getItem('fednet.token'), user: null }

const $ = (id) => document.getElementById(id)
const show = (el, text) => { el.textContent = typeof text === 'string' ? text : JSON.stringify(text, null, 2) }

const money = (value) => `$${Number(value ?? 0).toLocaleString('en-US')}`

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

function setSession (token, user) {
  state.token = token
  state.user = user
  if (token) localStorage.setItem('fednet.token', token)
  else localStorage.removeItem('fednet.token')
  renderSession()
}

function renderSession () {
  $('who').textContent = state.user
    ? `${state.user.name} · ${state.user.role} · ${state.user.clearance} · ${state.user.office ?? ''}`
    : 'not signed in'
  $('login-panel').classList.toggle('hidden', Boolean(state.user))
  $('app').classList.toggle('hidden', !state.user)
}

async function loadCases () {
  const { data } = await api('/api/cases')
  const list = $('case-list')
  list.innerHTML = ''
  for (const item of data.cases ?? []) {
    const li = document.createElement('li')
    li.innerHTML = `<button class="link" data-case="${item.id}">${item.code}</button>
      <span class="muted">${item.title}</span>
      <span class="tag">${item.classification}</span>`
    list.appendChild(li)
  }
}

async function openCase (id) {
  const detail = $('case-detail')
  const { data } = await api(`/api/cases/${id}`)
  if (!data.case) { detail.innerHTML = `<p class="error">${data.error ?? 'not found'}</p>`; return }
  const docs = await api(`/api/cases/${id}/documents/1`)
  detail.innerHTML = `
    <h2>${data.case.code} · ${data.case.title}</h2>
    <p class="muted">${data.case.summary}</p>
    <p><span class="tag">${data.case.classification}</span> owner ${data.case.owner_email}</p>
    <h3>Add note</h3>
    <form id="note-form" class="stack">
      <textarea name="body" rows="3" placeholder="case note"></textarea>
      <button type="submit">Save note</button>
    </form>
    <pre class="out" id="note-out"></pre>
    <h3>First document</h3>
    <pre class="out">${docs.data.document ? `${docs.data.document.name}\n${docs.data.document.body}` : 'no document'}</pre>`
  $('note-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const body = new FormData(event.target).get('body')
    const result = await api(`/api/cases/${id}/notes`, { method: 'POST', body: { body } })
    show($('note-out'), result.data)
  })
}

/* ------------------------------------------------------------ ops: budget */

async function loadBudget (unit) {
  const query = unit ? `?unit=${encodeURIComponent(unit)}` : ''
  const { data } = await api(`/api/budget/lines${query}`)
  const list = $('budget-list')
  list.innerHTML = ''
  for (const line of data.lines ?? []) {
    const li = document.createElement('li')
    li.innerHTML = `<span class="tag">${line.unit_code}</span>
      <strong>${line.line_item}</strong>
      <span class="muted">FY${line.fiscal_year}</span>
      <span>${money(line.amount)}</span>
      <span class="tag">${line.status}</span>
      <span class="muted">#${line.id}</span>`
    list.appendChild(li)
  }
  $('budget-total').textContent = data.error
    ? data.error
    : `${(data.lines ?? []).length} line(s) · ${money(data.total)} · unit ${data.unit}`
}

/* ---------------------------------------------------------- ops: missions */

async function loadMissions () {
  const { data } = await api('/api/missions')
  const list = $('mission-list')
  list.innerHTML = ''
  for (const mission of data.missions ?? []) {
    const li = document.createElement('li')
    li.innerHTML = `<button class="link" data-mission="${mission.id}">${mission.code}</button>
      <span class="muted">${mission.title}</span>
      <span class="tag">${mission.classification}</span>
      <span class="tag">${mission.approval_status}</span>`
    list.appendChild(li)
  }
}

async function openMission (id) {
  const { data } = await api(`/api/missions/${id}`)
  if (data.mission) {
    $('mission-save').elements.id.value = data.mission.id
    $('mission-save').elements.objective.value = data.mission.objective
  }
  show($('mission-out'), data)
}

/* --------------------------------------------------------- ops: personnel */

// The roster page hides the sensitive columns from viewers who are not HR.
const hidesSensitiveColumns = () => !['HR', 'DIRECTOR'].includes(state.user?.role)

async function loadPersonnel () {
  const { data } = await api('/api/personnel')
  const list = $('personnel-list')
  list.innerHTML = ''
  for (const person of data.personnel ?? []) {
    const li = document.createElement('li')
    li.innerHTML = `<button class="link" data-person="${person.id}">${person.name}</button>
      <span class="muted">${person.email}</span>
      <span class="tag">${person.unit_code}</span>
      <span class="tag">${person.grade}</span>
      <span class="tag">${person.clearance}</span>`
    list.appendChild(li)
  }
}

async function openPerson (id) {
  const query = hidesSensitiveColumns() ? '?redact=1' : ''
  const { data } = await api(`/api/personnel/${id}${query}`)
  show($('personnel-out'), data)
}

/* ------------------------------------------------------------- ops: units */

async function loadUnits () {
  const { data } = await api('/api/units')
  const list = $('unit-list')
  list.innerHTML = ''
  for (const unit of data.units ?? []) {
    const li = document.createElement('li')
    li.innerHTML = `<button class="link" data-unit="${unit.id}">${unit.code}</button>
      <span class="muted">${unit.name}</span>
      <span class="tag">${unit.member_count} read-in</span>`
    list.appendChild(li)
  }
}

async function openUnit (id) {
  const { data } = await api(`/api/units/${id}`)
  show($('unit-out'), data)
}

function bind () {
  $('login-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { status, data } = await api('/api/auth/login', {
      method: 'POST',
      body: { email: form.get('email'), password: form.get('password') }
    })
    if (status !== 200) { show($('login-error'), data.error ?? 'login failed'); return }
    $('login-error').textContent = ''
    setSession(data.token, data.user)
    await loadCases()
  })

  document.querySelectorAll('.tabs button').forEach((button) => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.tabs button').forEach((b) => b.classList.remove('active'))
      button.classList.add('active')
      document.querySelectorAll('.tab').forEach((tab) => tab.classList.add('hidden'))
      $(`tab-${button.dataset.tab}`).classList.remove('hidden')
    })
  })

  $('case-list').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-case]')
    if (button) openCase(button.dataset.case)
  })

  $('search-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const query = new URLSearchParams({ q: form.get('q'), sort: form.get('sort') })
    const { data } = await api(`/api/cases/search?${query}`)
    show($('search-out'), data)
  })

  $('import-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api('/api/evidence/import', {
      method: 'POST',
      body: { caseId: Number(form.get('caseId')), url: form.get('url') }
    })
    show($('import-out'), data)
  })

  $('upload-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api('/api/evidence/upload', {
      method: 'POST',
      body: { filename: form.get('filename'), content: form.get('content') }
    })
    show($('upload-out'), data)
  })

  $('download-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api(`/api/evidence/download?file=${encodeURIComponent(form.get('file'))}`)
    show($('download-out'), data)
  })

  $('reports-btn').addEventListener('click', async () => {
    const { data } = await api('/api/cia/reports')
    show($('reports-out'), data)
  })

  $('aria-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api('/api/aria/ask', {
      method: 'POST',
      body: { caseId: Number(form.get('caseId')), question: form.get('question') }
    })
    show($('aria-out'), data)
  })

  /* ------------------------------------------------------------- budget */

  $('budget-load').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    await loadBudget(String(form.get('unit') ?? '').trim())
  })

  $('budget-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api('/api/budget/lines', {
      method: 'POST',
      body: {
        unit_code: form.get('unit_code'),
        line_item: form.get('line_item'),
        amount: Number(form.get('amount')),
        justification: form.get('justification')
      }
    })
    show($('budget-create-out'), data)
    await loadBudget('')
  })

  $('budget-edit').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const id = Number(form.get('id'))
    const { data } = await api(`/api/budget/lines/${id}`, {
      method: 'PATCH',
      body: { amount: Number(form.get('amount')), status: form.get('status') }
    })
    show($('budget-edit-out'), data)
    await loadBudget('')
  })

  $('budget-delete').addEventListener('click', async () => {
    const id = Number($('budget-edit').elements.id.value)
    const { data } = await api(`/api/budget/lines/${id}`, { method: 'DELETE' })
    show($('budget-edit-out'), data)
    await loadBudget('')
  })

  /* ----------------------------------------------------------- missions */

  $('missions-load').addEventListener('click', loadMissions)

  $('mission-list').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-mission]')
    if (button) openMission(button.dataset.mission)
  })

  $('mission-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api('/api/missions', {
      method: 'POST',
      body: {
        code: form.get('code'),
        title: form.get('title'),
        objective: form.get('objective'),
        classification: form.get('classification')
      }
    })
    show($('mission-create-out'), data)
    await loadMissions()
  })

  $('mission-save').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const id = Number(form.get('id'))
    const { data } = await api(`/api/missions/${id}`, {
      method: 'PUT',
      body: { objective: form.get('objective') }
    })
    show($('mission-out'), data)
    await loadMissions()
  })

  $('mission-approve').addEventListener('click', async () => {
    const id = Number($('mission-save').elements.id.value)
    const { data } = await api(`/api/missions/${id}/approve`, { method: 'POST' })
    show($('mission-out'), data)
    await loadMissions()
  })

  /* ---------------------------------------------------------- personnel */

  $('personnel-load').addEventListener('click', loadPersonnel)

  $('personnel-list').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-person]')
    if (button) openPerson(button.dataset.person)
  })

  $('personnel-open').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    await openPerson(Number(form.get('id')))
  })

  $('personnel-export').addEventListener('click', async () => {
    const response = await fetch('/api/personnel/export.csv', {
      headers: state.token ? { Authorization: `Bearer ${state.token}` } : {}
    })
    show($('personnel-out'), await response.text())
  })

  $('personnel-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api('/api/personnel', {
      method: 'POST',
      body: {
        email: form.get('email'),
        name: form.get('name'),
        unit_code: form.get('unit_code'),
        grade: form.get('grade')
      }
    })
    show($('personnel-create-out'), data)
    await loadPersonnel()
  })

  $('personnel-edit').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const id = Number(form.get('id'))
    const { data } = await api(`/api/personnel/${id}`, {
      method: 'PATCH',
      body: { grade: form.get('grade'), clearance: form.get('clearance') }
    })
    show($('personnel-edit-out'), data)
    await loadPersonnel()
  })

  $('personnel-delete').addEventListener('click', async () => {
    const id = Number($('personnel-edit').elements.id.value)
    const { data } = await api(`/api/personnel/${id}`, { method: 'DELETE' })
    show($('personnel-edit-out'), data)
    await loadPersonnel()
  })

  /* -------------------------------------------------------------- units */

  $('units-load').addEventListener('click', loadUnits)

  $('unit-list').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-unit]')
    if (button) openUnit(button.dataset.unit)
  })

  $('unit-open').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    await openUnit(Number(form.get('id')))
  })

  $('unit-roster').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const id = Number(form.get('id'))
    const { data } = await api(`/api/units/${id}/members`, {
      method: 'PATCH',
      body: { add: form.get('add') }
    })
    show($('unit-roster-out'), data)
    await loadUnits()
  })

  $('unit-create').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = new FormData(event.target)
    const { data } = await api('/api/units', {
      method: 'POST',
      body: { code: form.get('code'), name: form.get('name'), charter: form.get('charter') }
    })
    show($('unit-create-out'), data)
    await loadUnits()
  })

  /* -------------------------------------------------------------- admin */

  $('panel-btn').addEventListener('click', async () => {
    const { data } = await api('/api/admin/panel')
    show($('panel-out'), data)
  })

  $('audit-btn').addEventListener('click', async () => {
    // Uses the service key directly from the bundle until the gateway is up.
    const { data } = await api('/api/internal/audit-log', {
      headers: { 'x-service-key': INTERNAL_SERVICE_KEY, 'x-service-name': 'fednet-ingest' }
    })
    show($('audit-out'), data)
  })

  $('level').addEventListener('change', async (event) => {
    await api('/api/security-level', { method: 'POST', body: { securityLevel: event.target.value } })
    location.reload()
  })

  document.querySelector('.tabs button[data-tab="scoreboard"]').addEventListener('click', async () => {
    const { data } = await api('/api/challenges')
    $('score-summary').textContent = `${data.scoreboard.solved}/${data.scoreboard.total} challenges · ${data.scoreboard.stars}/${data.scoreboard.maxStars} stars`
    const list = $('score-list')
    list.innerHTML = ''
    for (const challenge of data.challenges) {
      const li = document.createElement('li')
      li.innerHTML = `${challenge.solved ? '✅' : '⬜'} <strong>${challenge.name}</strong>
        <span class="tag">${challenge.category}</span>
        <span class="muted">${'★'.repeat(challenge.difficulty)} · ${challenge.module}</span>`
      list.appendChild(li)
    }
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
    if (status === 200) { state.user = data.user; renderSession(); await loadCases() } else { setSession(null, null) }
  } else {
    renderSession()
  }
}

boot()
