const API_BASE = '/api'

const RETRY_STATUS = new Set([429, 502, 503, 504])
const RETRY_DELAYS = [400, 1200]
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

async function apiGet(url) {
  for (let attempt = 0; ; attempt++) {
    let res
    try {
      res = await fetch(url)
    } catch (err) {
      if (attempt >= RETRY_DELAYS.length) throw err
      await sleep(RETRY_DELAYS[attempt])
      continue
    }
    if (!RETRY_STATUS.has(res.status) || attempt >= RETRY_DELAYS.length) return res
    const after = Number(res.headers.get('Retry-After'))
    await sleep(after > 0 ? Math.min(after * 1000, 3000) : RETRY_DELAYS[attempt])
  }
}

const WRITE_HEADERS = { 'X-Melissae-Request': '1' }
const JSON_WRITE_HEADERS = { ...WRITE_HEADERS, 'Content-Type': 'application/json' }

// Fetch paginated logs (accepts a sensor_id string or { sensor_id, log_id })
export async function fetchLogs(opts = {}) {
  const options = typeof opts === 'string' ? { sensor_id: opts } : (opts || {})
  const params = new URLSearchParams()
  if (options.sensor_id) params.set('sensor_id', options.sensor_id)
  if (options.log_id) params.set('log_id', options.log_id)
  if (options.limit) params.set('limit', options.limit)
  if (options.skip) params.set('skip', options.skip)
  const qs = params.toString()
  const res = await apiGet(`${API_BASE}/logs${qs ? `?${qs}` : ''}`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}

export async function fetchLogStats(filters = {}) {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(filters)) {
    if (v != null && v !== '' && !(k === 'range' && v === 'all')) params.set(k, v)
  }
  const qs = params.toString()
  const res = await apiGet(`${API_BASE}/logs/stats${qs ? `?${qs}` : ''}`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}

// Fetch date × hour × protocol × sensor buckets aggregated server-side over all
// logs. Bucket rows look like logs ({ date, hour, protocol, sensor_id }) plus a
// `count` weight, so chart components accept them directly.
export async function fetchLogTimeline(filters = {}) {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(filters)) {
    if (v != null && v !== '' && !(k === 'range' && v === 'all')) params.set(k, v)
  }
  const qs = params.toString()
  const res = await apiGet(`${API_BASE}/logs/timeline${qs ? `?${qs}` : ''}`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  const data = await res.json()
  return Array.isArray(data?.buckets) ? data.buckets : []
}


function query(params = {}) {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v != null && v !== '' && !(k === 'range' && v === 'all')) qs.set(k, v)
  }
  const str = qs.toString()
  return str ? `?${str}` : ''
}

async function getJson(path, params) {
  const res = await apiGet(`${API_BASE}${path}${query(params)}`)
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    const err = new Error(data?.error || `API error ${res.status}`)
    err.status = res.status
    err.data = data
    throw err
  }
  if (data === null) throw new Error('Unreadable answer from the API')
  return data
}

export function fetchThreats({ sensor_id, range, verdict, campaign } = {}) {
  return getJson('/threats', { sensor_id, range, verdict, campaign })
}

export function searchLogs({ q, sensor_id, range, limit, skip, order } = {}) {
  return getJson('/logs/search', { q, sensor_id, range, limit, skip, order })
}

export function logsExportUrl({ q, sensor_id, range } = {}) {
  return `${API_BASE}/logs/export${query({ q, sensor_id, range })}`
}

export function fetchTrends({ sensor_id } = {}) {
  return getJson('/logs/trends', { sensor_id })
}

export function fetchInsights({ sensor_id, range } = {}) {
  return getJson('/insights', { sensor_id, range })
}

export function fetchCampaigns({ sensor_id, range } = {}) {
  return getJson('/campaigns', { sensor_id, range })
}

export function fetchCampaign(id) {
  return getJson(`/campaigns/${encodeURIComponent(id)}`)
}

export function fetchAttacker(ip) {
  return getJson(`/attackers/${encodeURIComponent(ip)}`)
}

export function fetchNotes() {
  return getJson('/notes')
}

export async function saveNote(ip, text) {
  const res = await fetch(`${API_BASE}/attackers/${encodeURIComponent(ip)}/note`, {
    method: 'POST',
    headers: JSON_WRITE_HEADERS,
    body: JSON.stringify({ text }),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data?.error || `API error ${res.status}`)
  return data
}


export async function fetchInspektorReport() {
  const res = await apiGet(`${API_BASE}/inspektor/report`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}

const INSPEKTOR_DOWN = { enabled: false, ready: false, configured: false, model: null, modelIssue: null }
const STATUS_TIMEOUT_MS = 6000
const STATUS_FRESH_MS = 15000
export const STATUS_STALE_RECHECK_MS = 1500
let inspektorStatusCache = null
let inspektorStatusInflight = null

function normalizeStatus(data) {
  if (!data || typeof data !== 'object') {
    const known = inspektorStatusCache?.value
    return known && !known.failed ? { ...known, stale: true } : { ...INSPEKTOR_DOWN, failed: true }
  }
  return {
    enabled: Boolean(data.enabled),
    ready: Boolean(data.ready),
    configured: Boolean(data.configured),
    model: typeof data.model === 'string' ? data.model : null,
    modelIssue: typeof data.model_issue === 'string' ? data.model_issue : null,
    stale: data.stale === true,
  }
}

export function cachedInspektorStatus() {
  return inspektorStatusCache ? { ...inspektorStatusCache.value, checkedAt: inspektorStatusCache.checkedAt } : null
}

export function fetchInspektorStatus({ refresh = false } = {}) {
  const fresh = inspektorStatusCache && Date.now() - inspektorStatusCache.at < STATUS_FRESH_MS
  if (!refresh && fresh) return Promise.resolve(cachedInspektorStatus())
  if (!refresh && inspektorStatusInflight) return inspektorStatusInflight
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), STATUS_TIMEOUT_MS)
  const request = fetch(`${API_BASE}/inspektor/status${refresh ? '?refresh=1' : ''}`, { signal: ctrl.signal })
    .then(res => (res.ok ? res.json() : null))
    .catch(() => null)
    .then(data => {
      const value = normalizeStatus(data)
      const at = value.stale || value.failed ? Date.now() - STATUS_FRESH_MS + STATUS_STALE_RECHECK_MS - 500 : Date.now()
      inspektorStatusCache = { value, at, checkedAt: new Date().toISOString() }
      return cachedInspektorStatus()
    })
    .finally(() => {
      clearTimeout(timer)
      if (inspektorStatusInflight === request) inspektorStatusInflight = null
    })
  inspektorStatusInflight = request
  return request
}

export async function fetchSkills() {
  const res = await apiGet(`${API_BASE}/skills`)
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data?.error || `API error ${res.status}`)
  return Array.isArray(data?.skills) ? data.skills : []
}

export async function generateInspektorReport() {
  const res = await fetch(`${API_BASE}/inspektor/generate`, {
    method: 'POST',
    headers: WRITE_HEADERS,
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data?.error || `API error ${res.status}`)
  return data
}


export async function sendInspektorChat(message, history = []) {
  const res = await fetch(`${API_BASE}/inspektor/chat`, {
    method: 'POST',
    headers: JSON_WRITE_HEADERS,
    body: JSON.stringify({ message, history }),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data?.error || `API error ${res.status}`)
  return data
}


export async function fetchSensors() {
  const res = await apiGet(`${API_BASE}/sensors`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}


export async function fetchAlerts(filters = {}) {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(filters)) {
    if (v != null && v !== '' && !(k === 'range' && v === 'all')) params.set(k, v)
  }
  const qs = params.toString()
  const res = await apiGet(`${API_BASE}/alerts${qs ? `?${qs}` : ''}`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}


export async function fetchAlertCounts(filters = {}) {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(filters)) {
    if (v != null && v !== '' && !(k === 'range' && v === 'all')) params.set(k, v)
  }
  const qs = params.toString()
  const res = await apiGet(`${API_BASE}/alerts/count${qs ? `?${qs}` : ''}`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}

export function fetchAlertAttackers({ status, severity, rule_id, ip, sensor_id, range, limit } = {}) {
  return getJson('/alerts/attackers', { status, severity, rule_id, ip, sensor_id, range, limit })
}

export const ALERTS_CHANGED = 'melissae:alerts-changed'
const notifyAlertsChanged = () => window.dispatchEvent(new Event(ALERTS_CHANGED))

export async function updateAlertsBulk(ids, status) {
  const CHUNK = 500
  let updated = 0
  for (let i = 0; i < ids.length; i += CHUNK) {
    const slice = ids.slice(i, i + CHUNK)
    const res = await fetch(`${API_BASE}/alerts/bulk-status`, {
      method: 'POST',
      headers: JSON_WRITE_HEADERS,
      body: JSON.stringify({ ids: slice, status }),
    })
    if (!res.ok) throw new Error(`API error ${res.status}`)
    const json = await res.json()
    updated += json.updated || 0
  }
  notifyAlertsChanged()
  return { status: 'ok', updated }
}


export async function fetchRules() {
  const res = await apiGet(`${API_BASE}/rules`)
  if (!res.ok) throw new Error(`API error ${res.status}`)
  return res.json()
}
