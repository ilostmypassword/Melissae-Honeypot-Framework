// Format a number into a compact human-readable string (1.2K, 3.4M, 5.6B)
export function formatNumber(n) {
  if (!Number.isFinite(n)) return n
  if (n >= 1_000_000_000) {
    return (n / 1_000_000_000).toFixed(1).replace(/\.0$/, '') + 'B'
  }
  if (n >= 1_000_000) {
    return (n / 1_000_000).toFixed(1).replace(/\.0$/, '') + 'M'
  }
  if (n >= 1_000) {
    return (n / 1_000).toFixed(1).replace(/\.0$/, '') + 'K'
  }
  return String(n)
}

// Parse Melissae timestamps consistently as UTC.
export function parseTimestampValue(value) {
  if (!value) return null
  let raw = String(value).trim()
  if (!raw) return null

  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) raw = `${raw}T00:00:00Z`
  else raw = raw.replace(' ', 'T')

  raw = raw.replace(/(\.\d{3})\d+/, '$1')
  const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw)
  if (!hasTimezone) raw += 'Z'

  const parsed = new Date(raw)
  return Number.isNaN(parsed.getTime()) ? null : parsed
}


function parseLogTimestamp(log) {
  if (!log) return null
  return parseTimestampValue(log.timestamp)
    || parseTimestampValue(log.time)
    || parseTimestampValue(log.datetime)
    || parseTimestampValue(log.date && `${log.date}T${log.hour || '00:00:00'}`)
}

export function timestampToMs(value) {
  const parsed = parseTimestampValue(value)
  return parsed ? parsed.getTime() : NaN
}

function logTimestampToMs(log) {
  const parsed = parseLogTimestamp(log)
  return parsed ? parsed.getTime() : NaN
}

export function getLogDateKey(log) {
  const parsed = parseLogTimestamp(log)
  if (parsed) return parsed.toISOString().slice(0, 10)
  return typeof log?.date === 'string' ? log.date.slice(0, 10) : ''
}

export function getLogHourKey(log) {
  const parsed = parseLogTimestamp(log)
  if (parsed) return parsed.toISOString().slice(11, 19)
  return typeof log?.hour === 'string' ? log.hour.slice(0, 8) : ''
}

export function formatTimestampUTC(value) {
  const parsed = parseTimestampValue(value)
  if (!parsed) return value || '—'
  return parsed.toLocaleString('en-GB', {
    timeZone: 'UTC',
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }) + ' UTC'
}

export function formatLogTimestampUTC(log) {
  const parsed = parseLogTimestamp(log)
  return parsed ? formatTimestampUTC(parsed.toISOString()) : '—'
}

export function compareLogTimestampsDesc(a, b) {
  const ta = logTimestampToMs(a)
  const tb = logTimestampToMs(b)
  if (Number.isFinite(ta) && Number.isFinite(tb)) return tb - ta
  if (Number.isFinite(ta)) return -1
  if (Number.isFinite(tb)) return 1
  return String(b?.timestamp || '').localeCompare(String(a?.timestamp || ''))
}

export function sameUTCDate(a, b) {
  if (!a || !b) return false
  return a.toISOString().slice(0, 10) === b.toISOString().slice(0, 10)
}

export function countryFlag(cc) {
  if (typeof cc !== 'string' || !/^[A-Za-z]{2}$/.test(cc)) return null
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1F1E6 - 65 + c.charCodeAt(0)))
}

export function timeAgo(value, now = Date.now()) {
  const ms = timestampToMs(value)
  if (!Number.isFinite(ms)) return '—'
  const s = Math.max(0, Math.round((now - ms) / 1000))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '—'
  const s = Math.round(ms / 1000)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, '0')}s`
  const h = Math.floor(m / 60)
  return `${h}h ${String(m % 60).padStart(2, '0')}m`
}

export function isIpAddress(value) {
  const v = String(value || '').trim()
  if (/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(v)) return true
  return /^[0-9a-f:]+$/i.test(v) && v.includes(':') && v.split(':').length >= 3 && v.length <= 45
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

export function mqlTerm(field, value) {
  const v = String(value ?? '').replace(/"/g, '').trim()
  return /[\s():!]/.test(v) ? `${field}:"${v}"` : `${field}:${v}`
}

export function mitreUrl(id) {
  const [base, sub] = String(id).toUpperCase().split('.')
  return `https://attack.mitre.org/techniques/${base}/${sub ? `${sub}/` : ''}`
}

// setInterval that sleeps while the tab is hidden and catches up when it is shown again
export function every(fn, ms) {
  let last = Date.now()
  const run = () => { last = Date.now(); fn() }
  const timer = setInterval(() => { if (!document.hidden) run() }, ms)
  const onVisibility = () => { if (!document.hidden && Date.now() - last >= ms) run() }
  document.addEventListener('visibilitychange', onVisibility)
  return () => {
    clearInterval(timer)
    document.removeEventListener('visibilitychange', onVisibility)
  }
}
