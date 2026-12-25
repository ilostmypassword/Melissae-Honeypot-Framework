import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { fetchAlertCounts, fetchAlerts, fetchNotes, fetchRules, updateAlertsBulk } from '../api'
import { SeverityTag, AlertStatusTag, ProtocolTag } from '../components/Tags'
import IpLink from '../components/IpLink'
import PageTabs from '../components/PageTabs'
import LoadError from '../components/LoadError'
import { useScope } from '../context/ScopeContext'
import { useLatestRequest } from '../hooks'
import { every, formatNumber, formatTimestampUTC, mqlTerm, parseTimestampValue, sameUTCDate, timeAgo, timestampToMs } from '../utils'

const LAST_VISIT_KEY = 'melissae.alerts.lastVisit'
export const ALERT_TABS = [
  { to: '/alerts', label: 'Queue' },
  { to: '/alerts/rules', label: 'Detection rules' },
]
const SHORTCUTS = [
  ['j / k', 'Next / previous row'],
  ['x', 'Select row'],
  ['a', 'Acknowledge (selection or row)'],
  ['r', 'Resolve (selection or row)'],
  ['u', 'Re-open (selection or row)'],
  ['z', 'Undo the last status change'],
  ['e', 'Expand / collapse group'],
  ['o / Enter', 'Open attacker profile'],
  ['l', 'Show matching logs'],
  ['n', 'Toggle "new since last visit"'],
  ['?', 'Show this help'],
]

function readLastVisit() {
  try {
    const v = Number(localStorage.getItem(LAST_VISIT_KEY))
    return Number.isFinite(v) && v > 0 ? v : null
  } catch {
    return null
  }
}

function writeLastVisit() {
  try { localStorage.setItem(LAST_VISIT_KEY, String(Date.now())) } catch { /* ignore */ }
}

function isTypingTarget(el) {
  if (!el) return false
  const tag = el.tagName
  if (tag === 'INPUT') return !['checkbox', 'radio', 'button'].includes(el.type)
  return el.isContentEditable || tag === 'TEXTAREA' || tag === 'SELECT'
}

const REFRESH_INTERVAL = 20_000
const FETCH_LIMIT = 5000
const ROW_PAGE = 200
const MEMBER_PAGE = 100
const UNDO_MS = 10_000
const DEFAULT_STATUS = 'new,acknowledged'
const DONE_LABEL = { new: 'reopened', acknowledged: 'acknowledged', resolved: 'resolved' }
const STATUS_FILTERS = [
  { label: 'Active', value: DEFAULT_STATUS },
  { label: 'New', value: 'new' },
  { label: 'Acknowledged', value: 'acknowledged' },
  { label: 'Resolved', value: 'resolved' },
  { label: 'All', value: '' },
]
const SEVERITY_FILTERS = [
  { label: 'All', value: '' },
  { label: 'Critical', value: 'critical' },
  { label: 'High', value: 'high' },
  { label: 'Medium', value: 'medium' },
  { label: 'Low', value: 'low' },
]
const VIEW_MODES = [
  { label: 'Grouped', value: 'grouped' },
  { label: 'Flat', value: 'flat' },
]

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 }

function sortAlerts(list) {
  return [...list].sort((a, b) => {
    const aNew = a.status === 'new' ? 0 : 1
    const bNew = b.status === 'new' ? 0 : 1
    if (aNew !== bNew) return aNew - bNew
    return compareTimeDesc(a.created_at, b.created_at)
  })
}

function compareTimeAsc(a, b) {
  const ta = timestampToMs(a)
  const tb = timestampToMs(b)
  if (Number.isFinite(ta) && Number.isFinite(tb)) return ta - tb
  if (Number.isFinite(ta)) return -1
  if (Number.isFinite(tb)) return 1
  return String(a || '').localeCompare(String(b || ''))
}

function compareTimeDesc(a, b) {
  return -compareTimeAsc(a, b)
}

// Aggregate alerts by (rule_id, ip).
function buildGroups(list) {
  const map = new Map()
  for (const a of list) {
    const key = `${a.rule_id || '_'}|${a.ip || '_'}`
    let g = map.get(key)
    if (!g) {
      g = {
        key,
        rule_id: a.rule_id,
        rule_name: a.rule_name || a.rule_id,
        rule_mql: a.rule_mql || '',
        ip: a.ip || null,
        severity: a.severity,
        score: a.score || 0,
        protocol: a.protocol || null,
        ids: [],
        members: [],
        status_counts: { new: 0, acknowledged: 0, resolved: 0 },
        first_seen: a.created_at,
        last_seen: a.created_at,
      }
      map.set(key, g)
    }
    g.ids.push(a._id)
    g.members.push(a)
    g.status_counts[a.status] = (g.status_counts[a.status] || 0) + 1
    if ((SEVERITY_ORDER[a.severity] ?? 9) < (SEVERITY_ORDER[g.severity] ?? 9)) {
      g.severity = a.severity
    }
    if (g.protocol && a.protocol && a.protocol !== g.protocol) g.protocol = null
    if (compareTimeAsc(a.created_at, g.first_seen) < 0) g.first_seen = a.created_at
    if (compareTimeAsc(a.created_at, g.last_seen) > 0) g.last_seen = a.created_at
  }
  return [...map.values()]
    .sort((a, b) => {
      const aNew = (a.status_counts.new || 0) > 0 ? 0 : 1
      const bNew = (b.status_counts.new || 0) > 0 ? 0 : 1
      if (aNew !== bNew) return aNew - bNew
      return compareTimeDesc(a.last_seen, b.last_seen)
    })
    .map(g => ({
      ...g,
      members: g.members.slice().sort((a, b) => compareTimeDesc(a.created_at, b.created_at)),
    }))
}

// Aggregate group status: any "new" -> new, else any "acknowledged" -> acknowledged, else resolved
function groupStatus(g) {
  if ((g.status_counts.new || 0) > 0) return 'new'
  if ((g.status_counts.acknowledged || 0) > 0) return 'acknowledged'
  return 'resolved'
}

function _toDate(iso) {
  return parseTimestampValue(iso)
}

function _formatDate(d) {
  return d.toLocaleDateString('en-GB', { timeZone: 'UTC', year: 'numeric', month: 'short', day: '2-digit' })
}

function _formatHMS(d) {
  return d.toLocaleTimeString('en-GB', { timeZone: 'UTC', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
}

function formatTime(iso) {
  const d = _toDate(iso)
  if (!d) return iso || '—'
  return formatTimestampUTC(d.toISOString())
}

function shortTime(d) {
  const date = d.toLocaleDateString('en-GB', { timeZone: 'UTC', month: 'short', day: '2-digit' })
  const time = d.toLocaleTimeString('en-GB', { timeZone: 'UTC', hour: '2-digit', minute: '2-digit', hour12: false })
  return `${date} ${time}`
}

function memberTime(iso) {
  const d = _toDate(iso)
  if (!d) return iso || '—'
  return `${shortTime(d)}:${String(d.getUTCSeconds()).padStart(2, '0')}`
}

function TimeCell({ first, last }) {
  const fDate = _toDate(first)
  const lDate = _toDate(last ?? first)
  if (!lDate) return <span className="text-text-muted">—</span>
  const span = fDate && shortTime(fDate) !== shortTime(lDate)
  return (
    <div className="flex flex-col leading-tight" title={formatRange(first, last ?? first)}>
      <span className="text-xs text-text-primary tabular-nums">{shortTime(lDate)}</span>
      {span && (
        <span className="text-[11px] text-text-muted tabular-nums mt-0.5">
          since {sameUTCDate(fDate, lDate) ? _formatHMS(fDate).slice(0, 5) : shortTime(fDate)}
        </span>
      )}
    </div>
  )
}

function formatRange(first, last) {
  const fDate = _toDate(first)
  const lDate = _toDate(last)
  if (!fDate && !lDate) return '—'
  if (!fDate) return formatTime(last)
  if (!lDate) return formatTime(first)
  if (fDate.getTime() === lDate.getTime()) return formatTime(last)
  if (sameUTCDate(fDate, lDate)) {
    return `${_formatDate(lDate)}, ${_formatHMS(fDate)} → ${_formatHMS(lDate)} UTC`
  }
  return `${formatTime(first)} → ${formatTime(last)}`
}

function normalizeMql(query) {
  return String(query || '').trim().replace(/\s+/g, ' ')
}

function buildRuleIpQuery(ruleMql, ip) {
  const cleanRule = normalizeMql(ruleMql)
  const cleanIp = String(ip || '').trim()
  if (cleanRule && cleanIp) return `(${cleanRule}) AND ${mqlTerm('ip', cleanIp)}`
  if (cleanRule) return cleanRule
  if (cleanIp) return mqlTerm('ip', cleanIp)
  return ''
}

function fallbackAlertQuery(alert) {
  const log = alert?.log || {}
  const parts = []
  const sensorId = alert?.sensor_id || log.sensor_id
  if (sensorId) parts.push(mqlTerm('sensor_id', sensorId))
  if (alert?.ip || log.ip) parts.push(mqlTerm('ip', alert.ip || log.ip))
  if (alert?.protocol || log.protocol) parts.push(mqlTerm('protocol', alert.protocol || log.protocol))
  if (log.date) parts.push(mqlTerm('date', log.date))
  if (log.action) parts.push(mqlTerm('action', log.action))
  return parts.join(' AND ')
}

function alertSearchQuery(alert) {
  if (!alert) return ''
  return buildRuleIpQuery(alert.rule_mql, alert.ip || alert.log?.ip) || fallbackAlertQuery(alert)
}

function groupSearchQuery(group) {
  if (!group) return ''
  const ruleMql = group.rule_mql || group.members?.[0]?.rule_mql
  const query = buildRuleIpQuery(ruleMql, group.ip)
  if (query) return query
  const parts = []
  if (group.ip) parts.push(mqlTerm('ip', group.ip))
  if (group.protocol) parts.push(`protocol:${group.protocol}`)
  return parts.join(' AND ')
}

function countStats(alerts, groups, counts) {
  if (counts) {
    return {
      total: Number(counts.total || 0),
      groups: Number(counts.groups || 0),
      new: Number(counts.new || 0),
      acknowledged: Number(counts.acknowledged || 0),
      resolved: Number(counts.resolved || 0),
      critical: Number(counts.severity?.critical || 0),
    }
  }
  return {
    total:        alerts.length,
    groups:       groups.length,
    new:          alerts.filter(a => a.status === 'new').length,
    acknowledged: alerts.filter(a => a.status === 'acknowledged').length,
    resolved:     alerts.filter(a => a.status === 'resolved').length,
    critical:     alerts.filter(a => a.severity === 'critical').length,
  }
}


export default function Alerts() {
  const navigate = useNavigate()
  const { params: scopeParams } = useScope()
  const [searchParams, setSearchParams] = useSearchParams()
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState(null)
  const statusFilter = searchParams.get('status') ?? DEFAULT_STATUS
  const severityFilter = searchParams.get('severity') ?? ''
  const ruleFilter = searchParams.get('rule_id') ?? ''
  const viewMode = searchParams.get('view') === 'flat' ? 'flat' : 'grouped'
  const [selected, setSelected] = useState(new Set())
  const [expanded, setExpanded] = useState(new Set())
  const [alertCounts, setAlertCounts] = useState(null)
  const [busy, setBusy] = useState(false)
  const [notes, setNotes] = useState({})
  const [lastVisit] = useState(readLastVisit)
  const [onlySinceVisit, setOnlySinceVisit] = useState(false)
  const [focusKey, setFocusKey] = useState(null)
  const lastIdxRef = useRef(0)
  const [shown, setShown] = useState(ROW_PAGE)
  const [fetching, setFetching] = useState(false)
  const [undo, setUndo] = useState(null)
  const [failure, setFailure] = useState(null)
  const startRequest = useLatestRequest()
  const shownFilters = useRef(null)
  const [showHelp, setShowHelp] = useState(false)
  const [ruleCatalog, setRuleCatalog] = useState([])
  const tableRef = useRef(null)

  useEffect(() => {
    let cancelled = false
    fetchRules()
      .then(data => { if (!cancelled && Array.isArray(data)) setRuleCatalog(data) })
      .catch(() => {})
    return () => { cancelled = true }
  }, [])

  useEffect(() => {
    writeLastVisit()
    const onHide = () => { if (document.visibilityState === 'hidden') writeLastVisit() }
    document.addEventListener('visibilitychange', onHide)
    return () => {
      document.removeEventListener('visibilitychange', onHide)
      writeLastVisit()
    }
  }, [])

  const load = useCallback(async () => {
    const isCurrent = startRequest()
    const filters = { ...scopeParams }
    if (statusFilter) filters.status = statusFilter
    if (severityFilter) filters.severity = severityFilter
    if (ruleFilter) filters.rule_id = ruleFilter
    const requested = JSON.stringify(filters)
    try {
      const [data, counts, noteMap] = await Promise.all([
        fetchAlerts({ ...filters, limit: FETCH_LIMIT }),
        fetchAlertCounts(filters).catch(() => null),
        fetchNotes().catch(() => null),
      ])
      if (!isCurrent()) return
      setAlerts(sortAlerts(data))
      setAlertCounts(counts)
      if (noteMap) setNotes(noteMap)
      shownFilters.current = requested
      setLoaded(true)
      setError(null)
    } catch (err) {
      if (!isCurrent()) return
      if (shownFilters.current !== requested) {
        setAlerts([])
        setAlertCounts(null)
        setLoaded(false)
      }
      setError(err.message)
    } finally {
      if (isCurrent()) {
        setLoading(false)
        setFetching(false)
      }
    }
  }, [statusFilter, severityFilter, ruleFilter, scopeParams, startRequest])

  useEffect(() => {
    setFetching(true)
    setShown(ROW_PAGE)
    load()
    return every(load, REFRESH_INTERVAL)
  }, [load])


  const setParam = (key, value, defaultValue = '') => {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev)
      if (value === defaultValue) next.delete(key)
      else next.set(key, value)
      return next
    }, { replace: true })
  }

  const clearFilters = () => {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev)
      for (const k of ['status', 'severity', 'rule_id']) next.delete(k)
      return next
    }, { replace: true })
  }

  const ruleOptions = useMemo(() => {
    const seen = new Map()
    for (const r of ruleCatalog) {
      if (r.id) seen.set(r.id, r.name || r.id)
    }
    for (const a of alerts) {
      if (a.rule_id && !seen.has(a.rule_id)) seen.set(a.rule_id, a.rule_name || a.rule_id)
    }
    if (ruleFilter && !seen.has(ruleFilter)) seen.set(ruleFilter, ruleFilter)
    return [...seen.entries()].sort((a, b) => String(a[1]).localeCompare(String(b[1])))
  }, [alerts, ruleCatalog, ruleFilter])

  const isFresh = useCallback(ts => lastVisit != null && timestampToMs(ts) > lastVisit, [lastVisit])
  const allGroups = useMemo(() => buildGroups(alerts), [alerts])
  const freshCount = useMemo(() => allGroups.filter(g => isFresh(g.last_seen)).length, [allGroups, isFresh])
  const groups = useMemo(
    () => (onlySinceVisit ? allGroups.filter(g => isFresh(g.last_seen)) : allGroups),
    [allGroups, onlySinceVisit, isFresh],
  )
  const visibleAlerts = useMemo(
    () => (onlySinceVisit ? alerts.filter(a => isFresh(a.created_at)) : alerts),
    [alerts, onlySinceVisit, isFresh],
  )

  useEffect(() => {
    const visibleIds = new Set(alerts.map(a => a._id))
    setSelected(prev => {
      const next = new Set([...prev].filter(id => visibleIds.has(id)))
      return next.size === prev.size ? prev : next
    })
  }, [alerts])

  useEffect(() => {
    const visibleGroupKeys = new Set(groups.map(g => g.key))
    setExpanded(prev => {
      const next = new Set([...prev].filter(key => visibleGroupKeys.has(key)))
      return next.size === prev.size ? prev : next
    })
  }, [groups])

  const stats = useMemo(() => countStats(alerts, groups, alertCounts), [alerts, groups, alertCounts])

  const toggleSelected = id => {
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }
  const toggleSelectedMany = ids => {
    setSelected(prev => {
      const next = new Set(prev)
      const allSelected = ids.every(id => next.has(id))
      if (allSelected) ids.forEach(id => next.delete(id))
      else ids.forEach(id => next.add(id))
      return next
    })
  }
  const toggleAllFlat = () => {
    const visibleIds = visibleAlerts.map(a => a._id)
    setSelected(prev => visibleIds.length > 0 && visibleIds.every(id => prev.has(id)) ? new Set() : new Set(visibleIds))
  }
  const toggleAllGroups = () => {
    const allIds = groups.flatMap(g => g.ids)
    setSelected(prev => allIds.length > 0 && allIds.every(id => prev.has(id)) ? new Set() : new Set(allIds))
  }
  const toggleExpanded = key => {
    setExpanded(prev => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const bulkSet = async (ids, status) => {
    if (busy || !ids || ids.length === 0) return
    const wanted = new Set(ids)
    const before = {}
    for (const a of alerts) {
      if (wanted.has(a._id) && a.status !== status) (before[a.status] ||= []).push(a._id)
    }
    setBusy(true)
    setFailure(null)
    setUndo(null)
    try {
      await updateAlertsBulk(ids, status)
      setSelected(new Set())
      const changed = Object.values(before).reduce((n, l) => n + l.length, 0)
      if (changed > 0) setUndo({ before, text: `${formatNumber(changed)} alert${changed > 1 ? 's' : ''} ${DONE_LABEL[status]}` })
    } catch (err) {
      setFailure(`Alerts not updated: ${err.message}`)
    } finally {
      await load()
      setBusy(false)
    }
  }

  const undoLast = async () => {
    if (!undo || busy) return
    setBusy(true)
    setUndo(null)
    try {
      for (const [status, ids] of Object.entries(undo.before)) await updateAlertsBulk(ids, status)
    } catch (err) {
      setFailure(`Undo failed: ${err.message}`)
    } finally {
      await load()
      setBusy(false)
    }
  }

  useEffect(() => {
    if (!undo) return undefined
    const t = setTimeout(() => setUndo(null), UNDO_MS)
    return () => clearTimeout(t)
  }, [undo])

  const rows = viewMode === 'grouped' ? groups : visibleAlerts
  const rowMembers = row => (viewMode === 'grouped' ? row.members : [row])

  const rowKey = row => (viewMode === 'grouped' ? row.key : row._id)

  const focusIdx = focusKey == null ? -1 : rows.findIndex(row => rowKey(row) === focusKey)
  const focusRow = idx => {
    const row = rows[idx]
    if (!row) return
    lastIdxRef.current = idx
    if (idx >= shown) setShown(idx + ROW_PAGE)
    setFocusKey(rowKey(row))
  }

  useEffect(() => {
    if (focusKey == null) return
    if (focusIdx >= 0) lastIdxRef.current = focusIdx
    else if (rows.length > 0) setFocusKey(rowKey(rows[Math.min(lastIdxRef.current, rows.length - 1)]))
    else setFocusKey(null)
  }, [rows, focusKey, focusIdx]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (focusKey == null) return
    tableRef.current?.querySelector('tr.is-focused')?.scrollIntoView({ block: 'nearest' })
  }, [focusKey, shown])

  const keyHandler = useRef(null)
  keyHandler.current = e => {
    if (e.ctrlKey || e.metaKey || e.altKey || isTypingTarget(e.target)) return
    if (document.querySelector('[role="dialog"]') && !showHelp) return
    const row = focusIdx >= 0 ? rows[focusIdx] : null
    const targetMembers = statusFilterFn => {
      const pool = selected.size > 0
        ? alerts.filter(a => selected.has(a._id))
        : row ? rowMembers(row) : []
      return pool.filter(statusFilterFn).map(a => a._id)
    }
    const key = e.key
    if (key === 'Enter' && e.target.closest?.('button, a, input')) return
    if (key === '?') { setShowHelp(v => !v); e.preventDefault(); return }
    if (key === 'Escape') { setShowHelp(false); return }
    if (showHelp) return
    if (key === 'j' || key === 'ArrowDown') {
      focusRow(Math.min(rows.length - 1, focusIdx + 1))
    } else if (key === 'k' || key === 'ArrowUp') {
      focusRow(Math.max(0, focusIdx - 1))
    } else if (key === 'x' && row) {
      toggleSelectedMany(rowMembers(row).map(m => m._id))
    } else if (key === 'a') {
      bulkSet(targetMembers(m => m.status === 'new'), 'acknowledged')
    } else if (key === 'r') {
      bulkSet(targetMembers(m => m.status !== 'resolved'), 'resolved')
    } else if (key === 'u') {
      bulkSet(targetMembers(m => m.status !== 'new'), 'new')
    } else if (key === 'z') {
      undoLast()
    } else if (key === 'e' && row && viewMode === 'grouped') {
      toggleExpanded(row.key)
    } else if ((key === 'o' || key === 'Enter') && row?.ip) {
      navigate(`/attackers/${encodeURIComponent(row.ip)}`)
    } else if (key === 'l' && row) {
      const q = viewMode === 'grouped' ? groupSearchQuery(row) : alertSearchQuery(row)
      if (q) navigate(`/search?q=${encodeURIComponent(q)}`)
    } else if (key === 'n' && lastVisit != null) {
      setOnlySinceVisit(v => !v)
    } else {
      return
    }
    e.preventDefault()
  }

  useEffect(() => {
    const h = e => keyHandler.current?.(e)
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [])

  if (loading) {
    return (
      <div className="space-y-6 animate-fade-in">
        <div className="skeleton h-8 w-32" />
        <div className="skeleton h-24 rounded-xl" />
        <div className="skeleton h-96 rounded-xl" />
      </div>
    )
  }

  const groupedIds = groups.flatMap(g => g.ids)
  const groupedSelectedAll = groupedIds.length > 0 && groupedIds.every(id => selected.has(id))
  const flatSelectedAll = visibleAlerts.length > 0 && visibleAlerts.every(a => selected.has(a._id))

  const navigateLogsForAlert = alert => {
    if (alert?.log_id && /^[A-Fa-f0-9]+$/.test(alert.log_id)) {
      navigate(`/search?log_id=${encodeURIComponent(alert.log_id)}`)
      return
    }
    const query = alertSearchQuery(alert)
    if (query) navigate(`/search?q=${encodeURIComponent(query)}`)
  }

  const navigateLogsForGroup = group => {
    const query = groupSearchQuery(group)
    if (query) navigate(`/search?q=${encodeURIComponent(query)}`)
  }

  return (
    <div className="space-y-6 animate-fade-in">

      <PageTabs title="Alerts" tabs={ALERT_TABS}>
        <button
          onClick={() => setShowHelp(true)}
          className="text-xs text-text-muted hover:text-text-primary transition-colors"
          title="Keyboard shortcuts"
        >
          <kbd className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-surface-tertiary border border-border">?</kbd> Shortcuts
        </button>
      </PageTabs>

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 min-h-[32px]">
        <div className="flex items-center gap-x-4 gap-y-2 flex-wrap text-xs text-text-muted">
          {loaded && (
            <>
              <span>
                <span className="text-text-primary font-medium tabular-nums">{formatNumber(stats.total)}</span> alerts in{' '}
                <span className="text-text-primary font-medium tabular-nums">{formatNumber(stats.groups)}</span> groups
              </span>
              <span className="tabular-nums">{formatNumber(stats.new)} new</span>
              <span className="tabular-nums">{formatNumber(stats.acknowledged)} acknowledged</span>
            </>
          )}
          {stats.critical > 0 && <span className="tabular-nums text-verdict-malicious">{formatNumber(stats.critical)} critical</span>}
          {loaded && lastVisit != null && (
            <button
              onClick={() => setOnlySinceVisit(v => !v)}
              aria-pressed={onlySinceVisit}
              className={`px-2.5 py-1 rounded-full text-[11px] font-medium border transition-colors ${
                onlySinceVisit
                  ? 'bg-accent/15 border-accent/40 text-accent-hover'
                  : freshCount > 0
                    ? 'border-border text-text-primary hover:border-border-light'
                    : 'border-border text-text-muted hover:text-text-secondary'
              }`}
              title={`Last visit: ${formatTimestampUTC(new Date(lastVisit).toISOString())}`}
            >
              {freshCount > 0 && <span className="inline-block w-1.5 h-1.5 rounded-full bg-verdict-malicious mr-1.5 align-middle" aria-hidden="true" />}
              {freshCount} since your last visit · {timeAgo(new Date(lastVisit).toISOString())}
            </button>
          )}
        </div>
        {selected.size > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-text-muted">{selected.size} selected</span>
            <button
              disabled={busy}
              onClick={() => bulkSet([...selected], 'acknowledged')}
              className="btn"
            >
              Acknowledge
            </button>
            <button
              disabled={busy}
              onClick={() => bulkSet([...selected], 'resolved')}
              className="btn"
            >
              Resolve
            </button>
            <button
              disabled={busy}
              onClick={() => bulkSet([...selected], 'new')}
              className="btn"
            >
              Reopen
            </button>
            <button
              disabled={busy}
              onClick={() => setSelected(new Set())}
              className="px-3 py-1.5 text-xs text-text-muted hover:text-text-primary transition-colors"
            >
              Clear
            </button>
          </div>
        )}
      </div>

      {error && <LoadError stale={loaded} title="Unable to load alerts" message={error} onRetry={load} />}

      <div className="flex flex-col lg:flex-row lg:items-center gap-x-5 gap-y-3 flex-wrap">
        <FilterPills label="View"     options={VIEW_MODES}        value={viewMode}       onChange={v => setParam('view', v, 'grouped')} />
        <FilterPills label="Status"   options={STATUS_FILTERS}    value={statusFilter}   onChange={v => setParam('status', v, DEFAULT_STATUS)} />
        <FilterPills label="Severity" options={SEVERITY_FILTERS}  value={severityFilter} onChange={v => setParam('severity', v)} />
        <div className="flex items-center gap-1.5 min-w-0 max-w-full">
          <span className="text-xs text-text-muted">Rule</span>
          <select
            value={ruleFilter}
            onChange={e => setParam('rule_id', e.target.value)}
            aria-label="Rule"
            className="min-w-0 flex-1 lg:flex-none max-w-full px-2.5 py-1.5 bg-surface-secondary border border-border rounded-lg text-text-primary text-xs focus:border-border-light outline-none transition-colors"
          >
            <option value="">All rules</option>
            {ruleOptions.map(([id, name]) => (
              <option key={id} value={id}>{name}</option>
            ))}
          </select>
        </div>
      </div>


      <div className={`glass-card overflow-hidden transition-opacity ${fetching && loaded ? 'opacity-60' : ''}`} aria-busy={fetching} ref={tableRef}>
        {stats.total > alerts.length && (
          <div className="px-4 py-2 border-b border-border/50 bg-surface-tertiary/40 text-[11px] text-text-muted font-mono">
            Showing latest {formatNumber(alerts.length)} of {formatNumber(stats.total)} matching alerts. Counters include all matches; narrow the period, severity or rule to reach the others.
          </div>
        )}
        {rows.length === 0 ? (
          <div className="px-6 py-12 text-center text-text-muted text-sm">
            {!loaded ? 'Alerts could not be loaded.'
              : onlySinceVisit ? 'Nothing new since your last visit.'
                : statusFilter === DEFAULT_STATUS && !severityFilter && !ruleFilter
                  ? 'No active alert in this scope: the queue is clear.'
                  : (
                    <>
                      No alerts match the current filters.{' '}
                      <button onClick={clearFilters} className="text-accent hover:underline">Clear filters</button>
                    </>
                  )}
          </div>
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border">
                  <th className="px-3 py-2.5 text-left w-8">
                    <input
                      type="checkbox"
                      checked={viewMode === 'flat' ? flatSelectedAll : groupedSelectedAll}
                      onChange={viewMode === 'flat' ? toggleAllFlat : toggleAllGroups}
                      className="accent-accent"
                      aria-label="Select all"
                    />
                  </th>
                  {viewMode === 'grouped' && <th className="px-2 py-2.5 w-6" />}
                  <th className="th">
                    {viewMode === 'grouped' ? 'Last seen (UTC)' : 'Time (UTC)'}
                  </th>
                  <th className="th">Severity</th>
                  <th className="th min-w-[180px]">Rule</th>
                  <th className="th">Source IP</th>
                  {viewMode === 'grouped' ? (
                    <th className="th">Count</th>
                  ) : (
                    <>
                      <th className="th">Protocol</th>
                      <th className="th">Action</th>
                    </>
                  )}
                  <th className="th">Status</th>
                  <th className="th text-right"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {viewMode === 'grouped'
                  ? groups.slice(0, shown).map((g, idx) => (
                      <GroupRows
                        key={g.key}
                        idx={idx}
                        focused={idx === focusIdx}
                        fresh={isFresh(g.last_seen)}
                        note={notes[g.ip]?.text}
                        onFocus={() => focusRow(idx)}
                        group={g}
                        status={groupStatus(g)}
                        expanded={expanded.has(g.key)}
                        allSelected={g.ids.every(id => selected.has(id))}
                        busy={busy}
                        onToggleExpand={() => toggleExpanded(g.key)}
                        onToggleSelect={() => toggleSelectedMany(g.ids)}
                        onToggleMember={toggleSelected}
                        onNavigateGroupLogs={navigateLogsForGroup}
                        onNavigateAlertLogs={navigateLogsForAlert}
                        onAck={() => bulkSet(g.members.filter(m => m.status === 'new').map(m => m._id), 'acknowledged')}
                        onResolve={() => bulkSet(g.members.filter(m => m.status !== 'resolved').map(m => m._id), 'resolved')}
                        onReopen={() => bulkSet(g.members.filter(m => m.status !== 'new').map(m => m._id), 'new')}
                        memberSelected={selected}
                        onMemberStatus={(id, status) => bulkSet([id], status)}
                      />
                    ))
                  : visibleAlerts.slice(0, shown).map((a, idx) => (
                      <FlatRow
                        key={a._id}
                        idx={idx}
                        focused={idx === focusIdx}
                        fresh={isFresh(a.created_at)}
                        note={notes[a.ip]?.text}
                        onFocus={() => focusRow(idx)}
                        alert={a}
                        selected={selected.has(a._id)}
                        busy={busy}
                        onToggle={() => toggleSelected(a._id)}
                        onNavigateLogs={navigateLogsForAlert}
                        onStatus={(id, status) => bulkSet([id], status)}
                      />
                    ))}
              </tbody>
            </table>
            {rows.length > shown && (
              <button
                onClick={() => setShown(n => n + ROW_PAGE)}
                className="w-full py-2.5 text-xs font-semibold text-accent hover:bg-surface-hover/30 border-t border-border/50"
              >
                Show more ({formatNumber(rows.length - shown)} remaining)
              </button>
            )}
          </div>
        )}
      </div>

      <div role="status" className="fixed bottom-5 left-1/2 -translate-x-1/2 z-40">
        {failure && (
          <div className="glass-card flex items-center gap-4 px-4 py-2.5 text-xs text-verdict-malicious shadow-lg animate-slide-up">
            {failure}
            <button onClick={() => setFailure(null)} className="text-text-muted hover:text-text-primary" aria-label="Dismiss the error">✕</button>
          </div>
        )}
        {undo && (
          <div className="glass-card flex items-center gap-4 px-4 py-2.5 text-xs text-text-primary shadow-lg animate-slide-up">
            {undo.text}
            <button onClick={undoLast} disabled={busy} className="font-semibold text-accent hover:text-accent-hover">Undo</button>
            <button onClick={() => setUndo(null)} className="text-text-muted hover:text-text-primary" aria-label="Dismiss">✕</button>
          </div>
        )}
      </div>

      {showHelp && <ShortcutHelp onClose={() => setShowHelp(false)} />}
    </div>
  )
}

function ShortcutHelp({ onClose }) {
  return (
    <div
      className="fixed inset-0 z-[10000] flex items-center justify-center px-4 bg-black/60 backdrop-blur-sm animate-fade-in"
      onMouseDown={e => { if (e.target === e.currentTarget) onClose() }}
    >
      <div role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" className="glass-card w-full max-w-sm p-5 shadow-2xl">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-text-primary">Keyboard shortcuts</h2>
          <button onClick={onClose} className="text-text-muted hover:text-text-primary" aria-label="Close" autoFocus>✕</button>
        </div>
        <dl className="space-y-2">
          {SHORTCUTS.map(([k, label]) => (
            <div key={k} className="flex items-center justify-between gap-4 text-xs">
              <dt><kbd className="font-mono px-1.5 py-0.5 rounded bg-surface-tertiary border border-border text-text-primary">{k}</kbd></dt>
              <dd className="text-text-secondary text-right">{label}</dd>
            </div>
          ))}
        </dl>
      </div>
    </div>
  )
}

function rowClass(focused, fresh) {
  return `group/row border-b border-border/40 transition-colors ${
    focused ? 'is-focused bg-surface-hover/60' : 'hover:bg-surface-hover/30'
  } ${fresh ? 'shadow-[inset_2px_0_0] shadow-verdict-malicious/80' : ''}`
}

function FilterPills({ label, options, value, onChange }) {
  return (
    <div className="flex items-center gap-1.5 min-w-0 max-w-full">
      <span className="text-xs text-text-muted">{label}</span>
      <div className="flex bg-surface-secondary rounded-lg border border-border p-0.5 min-w-0 overflow-x-auto scrollbar-none">
        {options.map(o => (
          <button
            key={o.value || 'all'}
            onClick={() => onChange(o.value)}
            aria-pressed={value === o.value}
            className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap transition-colors ${
              value === o.value
                ? 'bg-surface-hover text-text-primary'
                : 'text-text-muted hover:text-text-secondary'
            }`}
          >
            {o.label}
          </button>
        ))}
      </div>
    </div>
  )
}

function GroupRows({
  idx, focused, fresh, note, onFocus,
  group, status, expanded, allSelected, busy,
  onToggleExpand, onToggleSelect, onToggleMember,
  onNavigateGroupLogs, onNavigateAlertLogs,
  onAck, onResolve, onReopen, memberSelected, onMemberStatus,
}) {
  const activeCount = (group.status_counts.new || 0) + (group.status_counts.acknowledged || 0)
  return (
    <>
      <tr data-row={idx} aria-current={focused || undefined} onClick={onFocus} className={rowClass(focused, fresh)}>
        <td className="px-3 py-2.5">
          <input
            type="checkbox"
            checked={allSelected}
            onChange={onToggleSelect}
            className="accent-accent"
            aria-label={`Select ${group.rule_name} from ${group.ip || 'unknown source'}`}
          />
        </td>
        <td className="px-2 py-2.5">
          <button
            onClick={onToggleExpand}
            className="text-text-muted hover:text-text-primary transition-colors"
            title={expanded ? 'Collapse' : 'Expand'}
            aria-label={`${expanded ? 'Collapse' : 'Expand'} ${group.rule_name}`}
            aria-expanded={expanded}
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"
              className={`transition-transform ${expanded ? 'rotate-90' : ''}`}>
              <polyline points="9 18 15 12 9 6" />
            </svg>
          </button>
        </td>
        <td className="px-3 py-2.5 whitespace-nowrap">
          <TimeCell first={group.first_seen} last={group.last_seen} />
        </td>
        <td className="px-3 py-2.5"><SeverityTag severity={group.severity} /></td>
        <td className="px-3 py-2.5">
          <div className="flex flex-col gap-0.5">
            <span className="text-[13px] text-text-primary">{group.rule_name}</span>
            <span className="text-[11px] text-text-muted tabular-nums">+{group.score} · {group.rule_id}</span>
          </div>
        </td>
        <td className="px-3 py-2.5">
          <IpLink ip={group.ip} note={note} />
        </td>
        <td className="px-3 py-2.5">
          <span className="inline-flex items-center gap-1.5">
            <span className="text-xs text-text-primary tabular-nums">{formatNumber(group.ids.length)}</span>
            {activeCount > 0 && activeCount !== group.ids.length && (
              <span className="text-[11px] text-text-muted tabular-nums">· {activeCount} active</span>
            )}
          </span>
        </td>
        <td className="px-3 py-2.5"><AlertStatusTag status={status} /></td>
        <td className="px-3 py-2.5 text-right">
          <div className="row-actions flex justify-end gap-0.5">
            {group.ip && (
              <button
                onClick={() => onNavigateGroupLogs(group)}
                className="btn-row"
                title="Show logs for this group"
              >
                Logs
              </button>
            )}
            {(group.status_counts.new || 0) > 0 && (
              <button
                disabled={busy}
                onClick={onAck}
                className="btn-row"
                title="Acknowledge all new alerts in group"
              >
                Ack
              </button>
            )}
            {activeCount > 0 && (
              <button
                disabled={busy}
                onClick={onResolve}
                className="btn-row"
                title="Resolve all active alerts in group"
              >
                Resolve
              </button>
            )}
            {activeCount === 0 && (
              <button
                disabled={busy}
                onClick={onReopen}
                className="btn-row"
                title="Re-open all alerts in group"
              >
                Reopen
              </button>
            )}
          </div>
        </td>
      </tr>
      {expanded && group.members.slice(0, MEMBER_PAGE).map(m => (
        <tr key={m._id} className="border-b border-border/20 bg-surface-tertiary/20 hover:bg-surface-hover/20 transition-colors">
          <td className="px-3 py-2 pl-6">
            <input
              type="checkbox"
              checked={memberSelected.has(m._id)}
              onChange={() => onToggleMember(m._id)}
              className="accent-accent"
              aria-label="Select this alert"
            />
          </td>
          <td colSpan={2} className="px-3 py-2 text-xs text-text-secondary tabular-nums whitespace-nowrap" title={formatTime(m.created_at)}>
            <span className="text-text-muted mr-1.5">└</span>{memberTime(m.created_at)}
          </td>
          <td className="px-3 py-2">
            {m.protocol ? <ProtocolTag protocol={m.protocol} /> : <span className="text-[11px] text-text-muted">—</span>}
          </td>
          <td colSpan={2} className="px-3 py-2 text-[11px] text-text-secondary truncate max-w-[280px]" title={m.log?.action}>
            {m.log?.action || '—'}
          </td>
          <td className="px-3 py-2 text-[10px] text-text-muted font-mono">
            {m.log?.user || ''}
          </td>
          <td className="px-3 py-2"><AlertStatusTag status={m.status} /></td>
          <td className="px-3 py-2 text-right">
            <div className="row-actions flex justify-end gap-0.5">
              {m.ip && (
                <button
                  onClick={() => onNavigateAlertLogs(m)}
                  className="btn-row"
                  title="Show the log that triggered this alert"
                >Log</button>
              )}
              {m.status === 'new' && (
                <button
                  disabled={busy}
                  onClick={() => onMemberStatus(m._id, 'acknowledged')}
                  className="btn-row"
                >Ack</button>
              )}
              {m.status !== 'resolved' && (
                <button
                  disabled={busy}
                  onClick={() => onMemberStatus(m._id, 'resolved')}
                  className="btn-row"
                >Resolve</button>
              )}
              {m.status !== 'new' && (
                <button
                  disabled={busy}
                  onClick={() => onMemberStatus(m._id, 'new')}
                  className="btn-row"
                >Reopen</button>
              )}
            </div>
          </td>
        </tr>
      ))}
      {expanded && group.members.length > MEMBER_PAGE && (
        <tr className="border-b border-border/20 bg-surface-tertiary/20">
          <td colSpan={9} className="px-3 py-2 text-center text-[11px] text-text-muted">
            {formatNumber(group.members.length - MEMBER_PAGE)} older alerts of this group are not drawn; group actions still cover them.
          </td>
        </tr>
      )}
    </>
  )
}

function FlatRow({ idx, focused, fresh, note, onFocus, alert: a, selected, busy, onToggle, onNavigateLogs, onStatus }) {
  return (
    <tr data-row={idx} aria-current={focused || undefined} onClick={onFocus} className={rowClass(focused, fresh)}>
      <td className="px-3 py-2.5">
        <input
          type="checkbox"
          checked={selected}
          onChange={onToggle}
          className="accent-accent"
          aria-label={`Select ${a.rule_name || a.rule_id}`}
        />
      </td>
      <td className="px-3 py-2.5 whitespace-nowrap">
        <TimeCell first={a.created_at} />
      </td>
      <td className="px-3 py-2.5"><SeverityTag severity={a.severity} /></td>
      <td className="px-3 py-2.5">
        <div className="flex flex-col gap-0.5">
          <span className="text-[13px] text-text-primary">{a.rule_name || a.rule_id}</span>
          <span className="text-[11px] text-text-muted tabular-nums">+{a.score} · {a.rule_id}</span>
        </div>
      </td>
      <td className="px-3 py-2.5">
        <IpLink ip={a.ip} note={note} />
      </td>
      <td className="px-3 py-2.5">
        {a.protocol ? <ProtocolTag protocol={a.protocol} /> : <span className="text-xs text-text-muted">—</span>}
      </td>
      <td className="px-3 py-2.5 text-xs text-text-secondary max-w-[260px] truncate" title={a.log?.action}>
        {a.log?.action || '—'}
      </td>
      <td className="px-3 py-2.5"><AlertStatusTag status={a.status} /></td>
      <td className="px-3 py-2.5 text-right">
        <div className="row-actions flex justify-end gap-0.5">
          {a.ip && (
            <button
              onClick={() => onNavigateLogs(a)}
              className="btn-row"
              title="Show the log that triggered this alert"
            >Log</button>
          )}
          {a.status !== 'acknowledged' && a.status !== 'resolved' && (
            <button
              disabled={busy}
              onClick={() => onStatus(a._id, 'acknowledged')}
              className="btn-row"
            >Ack</button>
          )}
          {a.status !== 'resolved' && (
            <button
              disabled={busy}
              onClick={() => onStatus(a._id, 'resolved')}
              className="btn-row"
            >Resolve</button>
          )}
          {a.status !== 'new' && (
            <button
              disabled={busy}
              onClick={() => onStatus(a._id, 'new')}
              className="btn-row"
            >Reopen</button>
          )}
        </div>
      </td>
    </tr>
  )
}
