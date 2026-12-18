import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { fetchAlertCounts, fetchAlerts, fetchNotes, updateAlertStatus, updateAlertsBulk } from '../api'
import { SeverityTag, AlertStatusTag, ProtocolTag } from '../components/Tags'
import IpLink from '../components/IpLink'
import PageTabs from '../components/PageTabs'
import { useScope } from '../context/ScopeContext'
import { formatNumber, formatTimestampUTC, parseTimestampValue, sameUTCDate, timeAgo, timestampToMs } from '../utils'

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
const STATUS_FILTERS = [
  { label: 'Active', value: 'new,acknowledged' },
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
export function buildGroups(list) {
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
export function groupStatus(g) {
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
  if (cleanRule && cleanIp) return `(${cleanRule}) AND ip:${cleanIp}`
  if (cleanRule) return cleanRule
  if (cleanIp) return `ip:${cleanIp}`
  return ''
}

function fallbackAlertQuery(alert) {
  const log = alert?.log || {}
  const parts = []
  const agentId = alert?.agent_id || log.agent_id
  if (agentId) parts.push(`agent_id:${agentId}`)
  if (alert?.ip || log.ip) parts.push(`ip:${alert.ip || log.ip}`)
  if (alert?.protocol || log.protocol) parts.push(`protocol:${alert.protocol || log.protocol}`)
  if (log.date) parts.push(`date:${log.date}`)
  if (log.action && !/\b(AND|OR)\b/i.test(log.action)) {
    parts.push(`action:${log.action}`)
  }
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
  if (group.ip) parts.push(`ip:${group.ip}`)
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
  const [error, setError] = useState(null)
  const [statusFilter, setStatusFilter] = useState(searchParams.get('status') ?? 'new,acknowledged')
  const [severityFilter, setSeverityFilter] = useState(searchParams.get('severity') ?? '')
  const [ruleFilter, setRuleFilter] = useState(searchParams.get('rule_id') ?? '')
  const [viewMode, setViewMode] = useState(searchParams.get('view') === 'flat' ? 'flat' : 'grouped')
  const [selected, setSelected] = useState(new Set())
  const [expanded, setExpanded] = useState(new Set())
  const [alertCounts, setAlertCounts] = useState(null)
  const [busy, setBusy] = useState(false)
  const [notes, setNotes] = useState({})
  const [lastVisit] = useState(readLastVisit)
  const [onlySinceVisit, setOnlySinceVisit] = useState(false)
  const [focusIdx, setFocusIdx] = useState(-1)
  const [showHelp, setShowHelp] = useState(false)
  const tableRef = useRef(null)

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
    try {
      const filters = { ...scopeParams }
      if (statusFilter) filters.status = statusFilter
      if (severityFilter) filters.severity = severityFilter
      if (ruleFilter) filters.rule_id = ruleFilter
      const [data, counts, noteMap] = await Promise.all([
        fetchAlerts({ ...filters, limit: 5000 }),
        fetchAlertCounts(filters).catch(() => null),
        fetchNotes().catch(() => null),
      ])
      setAlerts(sortAlerts(data))
      setAlertCounts(counts)
      if (noteMap) setNotes(noteMap)
      setError(null)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [statusFilter, severityFilter, ruleFilter, scopeParams])

  useEffect(() => {
    load()
    const t = setInterval(load, REFRESH_INTERVAL)
    return () => clearInterval(t)
  }, [load])


  useEffect(() => {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev)
      const put = (k, v) => (v ? next.set(k, v) : next.delete(k))
      put('status', statusFilter)
      put('severity', severityFilter)
      put('rule_id', ruleFilter)
      put('view', viewMode !== 'grouped' ? viewMode : '')
      return next.toString() === prev.toString() ? prev : next
    }, { replace: true })
  }, [statusFilter, severityFilter, ruleFilter, viewMode, setSearchParams])

  const ruleOptions = useMemo(() => {
    const seen = new Map()
    for (const a of alerts) {
      if (a.rule_id && !seen.has(a.rule_id)) seen.set(a.rule_id, a.rule_name || a.rule_id)
    }
    return [...seen.entries()].sort((a, b) => a[1].localeCompare(b[1]))
  }, [alerts])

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

  const setStatus = async (id, status) => {
    setBusy(true)
    try {
      await updateAlertStatus(id, status)
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const bulkSet = async (ids, status) => {
    if (!ids || ids.length === 0) return
    setBusy(true)
    try {
      await updateAlertsBulk(ids, status)
      setSelected(new Set())
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const rows = viewMode === 'grouped' ? groups : visibleAlerts
  const rowMembers = row => (viewMode === 'grouped' ? row.members : [row])

  useEffect(() => {
    setFocusIdx(i => (rows.length === 0 ? -1 : Math.min(i, rows.length - 1)))
  }, [rows.length])

  useEffect(() => {
    if (focusIdx < 0) return
    tableRef.current?.querySelector(`[data-row="${focusIdx}"]`)?.scrollIntoView({ block: 'nearest' })
  }, [focusIdx])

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
      if (rows.length) setFocusIdx(i => Math.min(rows.length - 1, i + 1))
    } else if (key === 'k' || key === 'ArrowUp') {
      if (rows.length) setFocusIdx(i => Math.max(0, i - 1))
    } else if (key === 'x' && row) {
      toggleSelectedMany(rowMembers(row).map(m => m._id))
    } else if (key === 'a') {
      bulkSet(targetMembers(m => m.status === 'new'), 'acknowledged')
    } else if (key === 'r') {
      bulkSet(targetMembers(m => m.status !== 'resolved'), 'resolved')
    } else if (key === 'u') {
      bulkSet(targetMembers(m => m.status !== 'new'), 'new')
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
          className="text-[11px] text-text-muted hover:text-text-primary transition-colors"
          title="Keyboard shortcuts"
        >
          <kbd className="font-mono px-1.5 py-0.5 rounded bg-surface-tertiary border border-border">?</kbd> shortcuts
        </button>
      </PageTabs>

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 min-h-[32px]">
        <div className="flex items-center gap-3 flex-wrap">
          <span className="text-[11px] text-text-muted font-mono tracking-wide">
            {stats.total} total · {stats.groups} groups · {stats.new} new
          </span>
          {lastVisit != null && (
            <button
              onClick={() => setOnlySinceVisit(v => !v)}
              aria-pressed={onlySinceVisit}
              className={`px-2.5 py-1 rounded-full text-[11px] font-semibold border transition-colors ${
                onlySinceVisit
                  ? 'bg-accent/15 border-accent/40 text-accent-hover'
                  : freshCount > 0
                    ? 'border-verdict-malicious/30 text-verdict-malicious hover:bg-verdict-malicious/10'
                    : 'border-border text-text-muted hover:text-text-secondary'
              }`}
              title={`Last visit: ${formatTimestampUTC(new Date(lastVisit).toISOString())}`}
            >
              {freshCount} new since last visit ({timeAgo(new Date(lastVisit).toISOString())})
            </button>
          )}
        </div>
        {selected.size > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-text-muted">{selected.size} selected</span>
            <button
              disabled={busy}
              onClick={() => bulkSet([...selected], 'acknowledged')}
              className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-verdict-suspicious/15 text-verdict-suspicious hover:bg-verdict-suspicious/25 transition-colors disabled:opacity-50"
            >
              Acknowledge
            </button>
            <button
              disabled={busy}
              onClick={() => bulkSet([...selected], 'resolved')}
              className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-verdict-benign/15 text-verdict-benign hover:bg-verdict-benign/25 transition-colors disabled:opacity-50"
            >
              Resolve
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

      {error && (
        <div className="glass-card text-verdict-malicious p-4 text-sm border-verdict-malicious/20">
          {error}
        </div>
      )}


      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <Stat label="Total" value={stats.total} />
        <Stat label="Groups" value={stats.groups} />
        <Stat label="New" value={stats.new} accent="malicious" />
        <Stat label="Acknowledged" value={stats.acknowledged} accent="suspicious" />
        <Stat label="Resolved" value={stats.resolved} accent="benign" />
        <Stat label="Critical" value={stats.critical} accent="malicious" />
      </div>


      <div className="glass-card p-4 flex flex-col lg:flex-row lg:items-center gap-3 flex-wrap">
        <FilterPills label="View"     options={VIEW_MODES}        value={viewMode}       onChange={setViewMode} />
        <FilterPills label="Status"   options={STATUS_FILTERS}    value={statusFilter}   onChange={setStatusFilter} />
        <FilterPills label="Severity" options={SEVERITY_FILTERS}  value={severityFilter} onChange={setSeverityFilter} />
        <div className="flex items-center gap-1.5">
          <span className="text-[10px] uppercase tracking-widest text-text-muted">Rule</span>
          <select
            value={ruleFilter}
            onChange={e => setRuleFilter(e.target.value)}
            className="px-2.5 py-1.5 bg-surface-tertiary border border-border rounded-lg text-text-primary text-xs focus:border-accent outline-none transition-colors"
          >
            <option value="">All rules</option>
            {ruleOptions.map(([id, name]) => (
              <option key={id} value={id}>{name}</option>
            ))}
          </select>
        </div>
      </div>


      <div className="glass-card overflow-hidden" ref={tableRef}>
        {stats.total > alerts.length && (
          <div className="px-4 py-2 border-b border-border/50 bg-surface-tertiary/40 text-[11px] text-text-muted font-mono">
            Showing latest {formatNumber(alerts.length)} of {formatNumber(stats.total)} matching alerts. Counters include all matches.
          </div>
        )}
        {rows.length === 0 ? (
          <div className="px-6 py-12 text-center text-text-muted text-sm">
            {onlySinceVisit ? 'Nothing new since your last visit.' : 'No alerts match the current filters.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border bg-surface-tertiary/50">
                  <th className="px-3 py-2.5 text-left w-8">
                    <input
                      type="checkbox"
                      checked={viewMode === 'flat' ? flatSelectedAll : groupedSelectedAll}
                      onChange={viewMode === 'flat' ? toggleAllFlat : toggleAllGroups}
                      className="accent-accent"
                    />
                  </th>
                  {viewMode === 'grouped' && <th className="px-2 py-2.5 w-6" />}
                  <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">
                    {viewMode === 'grouped' ? 'Last seen' : 'When'}
                  </th>
                  <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">Severity</th>
                  <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">Rule</th>
                  <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">Source IP</th>
                  {viewMode === 'grouped' ? (
                    <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">Count</th>
                  ) : (
                    <>
                      <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">Protocol</th>
                      <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">Action</th>
                    </>
                  )}
                  <th className="px-3 py-2.5 text-left text-[10px] uppercase tracking-widest text-text-muted">Status</th>
                  <th className="px-3 py-2.5 text-right text-[10px] uppercase tracking-widest text-text-muted">Manage</th>
                </tr>
              </thead>
              <tbody>
                {viewMode === 'grouped'
                  ? groups.map((g, idx) => (
                      <GroupRows
                        key={g.key}
                        idx={idx}
                        focused={idx === focusIdx}
                        fresh={isFresh(g.last_seen)}
                        note={notes[g.ip]?.text}
                        onFocus={() => setFocusIdx(idx)}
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
                        onMemberStatus={setStatus}
                      />
                    ))
                  : visibleAlerts.map((a, idx) => (
                      <FlatRow
                        key={a._id}
                        idx={idx}
                        focused={idx === focusIdx}
                        fresh={isFresh(a.created_at)}
                        note={notes[a.ip]?.text}
                        onFocus={() => setFocusIdx(idx)}
                        alert={a}
                        selected={selected.has(a._id)}
                        busy={busy}
                        onToggle={() => toggleSelected(a._id)}
                        onNavigateLogs={navigateLogsForAlert}
                        onStatus={setStatus}
                      />
                    ))}
              </tbody>
            </table>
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
          <button onClick={onClose} className="text-text-muted hover:text-text-primary" aria-label="Close">✕</button>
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
  return `border-b border-border/40 transition-colors ${
    focused ? 'bg-accent/10 outline outline-1 -outline-offset-1 outline-accent/40' : 'hover:bg-surface-hover/20'
  } ${fresh ? 'shadow-[inset_3px_0_0] shadow-verdict-malicious/70' : ''}`
}

function FilterPills({ label, options, value, onChange }) {
  return (
    <div className="flex items-center gap-1.5">
      <span className="text-[10px] uppercase tracking-widest text-text-muted">{label}</span>
      <div className="flex bg-surface-tertiary rounded-lg border border-border overflow-hidden">
        {options.map(o => (
          <button
            key={o.value || 'all'}
            onClick={() => onChange(o.value)}
            className={`px-2.5 py-1.5 text-xs font-medium transition-all ${
              value === o.value
                ? 'bg-accent/15 text-accent'
                : 'text-text-muted hover:text-text-secondary hover:bg-surface-hover/30'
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
      <tr data-row={idx} onClick={onFocus} className={rowClass(focused, fresh)}>
        <td className="px-3 py-2.5">
          <input
            type="checkbox"
            checked={allSelected}
            onChange={onToggleSelect}
            className="accent-accent"
          />
        </td>
        <td className="px-2 py-2.5">
          <button
            onClick={onToggleExpand}
            className="text-text-muted hover:text-text-primary transition-colors"
            title={expanded ? 'Collapse' : 'Expand'}
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"
              className={`transition-transform ${expanded ? 'rotate-90' : ''}`}>
              <polyline points="9 18 15 12 9 6" />
            </svg>
          </button>
        </td>
        <td className="px-3 py-2.5 text-xs text-text-secondary whitespace-nowrap font-mono">
          {formatRange(group.first_seen, group.last_seen)}
        </td>
        <td className="px-3 py-2.5"><SeverityTag severity={group.severity} /></td>
        <td className="px-3 py-2.5">
          <div className="flex flex-col gap-0.5">
            <span className="text-xs font-semibold text-text-primary">{group.rule_name}</span>
            <span className="text-[10px] text-text-muted font-mono">+{group.score} · {group.rule_id}</span>
          </div>
        </td>
        <td className="px-3 py-2.5">
          <IpLink ip={group.ip} note={note} />
        </td>
        <td className="px-3 py-2.5">
          <span className="inline-flex items-center gap-1.5">
            <span className="px-2 py-0.5 rounded-md bg-surface-tertiary text-text-primary text-xs font-semibold font-mono border border-border">
              {group.ids.length}
            </span>
            {activeCount > 0 && activeCount !== group.ids.length && (
              <span className="text-[10px] text-text-muted font-mono">{activeCount} active</span>
            )}
          </span>
        </td>
        <td className="px-3 py-2.5"><AlertStatusTag status={status} /></td>
        <td className="px-3 py-2.5 text-right">
          <div className="flex justify-end gap-1.5">
            {group.ip && (
              <button
                onClick={() => onNavigateGroupLogs(group)}
                className="px-2 py-1 text-[10px] font-semibold rounded bg-accent/15 text-accent hover:bg-accent/25 transition-colors"
                title="Show logs for this group"
              >
                LOGS
              </button>
            )}
            {(group.status_counts.new || 0) > 0 && (
              <button
                disabled={busy}
                onClick={onAck}
                className="px-2 py-1 text-[10px] font-semibold rounded bg-verdict-suspicious/15 text-verdict-suspicious hover:bg-verdict-suspicious/25 disabled:opacity-50 transition-colors"
                title="Acknowledge all new alerts in group"
              >
                ACK
              </button>
            )}
            {activeCount > 0 && (
              <button
                disabled={busy}
                onClick={onResolve}
                className="px-2 py-1 text-[10px] font-semibold rounded bg-verdict-benign/15 text-verdict-benign hover:bg-verdict-benign/25 disabled:opacity-50 transition-colors"
                title="Resolve all active alerts in group"
              >
                RESOLVE
              </button>
            )}
            {activeCount === 0 && (
              <button
                disabled={busy}
                onClick={onReopen}
                className="px-2 py-1 text-[10px] font-semibold rounded bg-surface-tertiary text-text-secondary hover:bg-surface-hover disabled:opacity-50 transition-colors"
                title="Re-open all alerts in group"
              >
                REOPEN
              </button>
            )}
          </div>
        </td>
      </tr>
      {expanded && group.members.map(m => (
        <tr key={m._id} className="border-b border-border/20 bg-surface-tertiary/20 hover:bg-surface-hover/20 transition-colors">
          <td className="px-3 py-2 pl-6">
            <input
              type="checkbox"
              checked={memberSelected.has(m._id)}
              onChange={() => onToggleMember(m._id)}
              className="accent-accent"
            />
          </td>
          <td colSpan={2} className="px-3 py-2 text-[11px] text-text-secondary font-mono whitespace-nowrap">
            └ {formatTime(m.created_at)}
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
            <div className="flex justify-end gap-1.5">
              {m.ip && (
                <button
                  onClick={() => onNavigateAlertLogs(m)}
                  className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-accent/15 text-accent hover:bg-accent/25 transition-colors"
                  title="Show the log that triggered this alert"
                >LOG</button>
              )}
              {m.status === 'new' && (
                <button
                  disabled={busy}
                  onClick={() => onMemberStatus(m._id, 'acknowledged')}
                  className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-verdict-suspicious/15 text-verdict-suspicious hover:bg-verdict-suspicious/25 disabled:opacity-50 transition-colors"
                >ACK</button>
              )}
              {m.status !== 'resolved' && (
                <button
                  disabled={busy}
                  onClick={() => onMemberStatus(m._id, 'resolved')}
                  className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-verdict-benign/15 text-verdict-benign hover:bg-verdict-benign/25 disabled:opacity-50 transition-colors"
                >RESOLVE</button>
              )}
              {m.status !== 'new' && (
                <button
                  disabled={busy}
                  onClick={() => onMemberStatus(m._id, 'new')}
                  className="px-1.5 py-0.5 text-[10px] font-semibold rounded bg-surface-tertiary text-text-secondary hover:bg-surface-hover disabled:opacity-50 transition-colors"
                >REOPEN</button>
              )}
            </div>
          </td>
        </tr>
      ))}
    </>
  )
}

function FlatRow({ idx, focused, fresh, note, onFocus, alert: a, selected, busy, onToggle, onNavigateLogs, onStatus }) {
  return (
    <tr data-row={idx} onClick={onFocus} className={rowClass(focused, fresh)}>
      <td className="px-3 py-2.5">
        <input
          type="checkbox"
          checked={selected}
          onChange={onToggle}
          className="accent-accent"
        />
      </td>
      <td className="px-3 py-2.5 text-xs text-text-secondary whitespace-nowrap font-mono">
        {formatTime(a.created_at)}
      </td>
      <td className="px-3 py-2.5"><SeverityTag severity={a.severity} /></td>
      <td className="px-3 py-2.5">
        <div className="flex flex-col gap-0.5">
          <span className="text-xs font-semibold text-text-primary">{a.rule_name || a.rule_id}</span>
          <span className="text-[10px] text-text-muted font-mono">+{a.score} · {a.rule_id}</span>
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
        <div className="flex justify-end gap-1.5">
          {a.ip && (
            <button
              onClick={() => onNavigateLogs(a)}
              className="px-2 py-1 text-[10px] font-semibold rounded bg-accent/15 text-accent hover:bg-accent/25 transition-colors"
              title="Show the log that triggered this alert"
            >LOG</button>
          )}
          {a.status !== 'acknowledged' && a.status !== 'resolved' && (
            <button
              disabled={busy}
              onClick={() => onStatus(a._id, 'acknowledged')}
              className="px-2 py-1 text-[10px] font-semibold rounded bg-verdict-suspicious/15 text-verdict-suspicious hover:bg-verdict-suspicious/25 disabled:opacity-50 transition-colors"
            >ACK</button>
          )}
          {a.status !== 'resolved' && (
            <button
              disabled={busy}
              onClick={() => onStatus(a._id, 'resolved')}
              className="px-2 py-1 text-[10px] font-semibold rounded bg-verdict-benign/15 text-verdict-benign hover:bg-verdict-benign/25 disabled:opacity-50 transition-colors"
            >RESOLVE</button>
          )}
          {a.status !== 'new' && (
            <button
              disabled={busy}
              onClick={() => onStatus(a._id, 'new')}
              className="px-2 py-1 text-[10px] font-semibold rounded bg-surface-tertiary text-text-secondary hover:bg-surface-hover disabled:opacity-50 transition-colors"
            >REOPEN</button>
          )}
        </div>
      </td>
    </tr>
  )
}

function Stat({ label, value, accent }) {
  const accentClass = {
    malicious: 'text-verdict-malicious',
    suspicious: 'text-verdict-suspicious',
    benign: 'text-verdict-benign',
  }[accent] || 'text-text-primary'
  return (
    <div className="glass-card px-4 py-3">
      <div className="text-[10px] uppercase tracking-widest text-text-muted">{label}</div>
      <div className={`text-2xl font-semibold font-mono mt-1 ${accentClass}`}>{value}</div>
    </div>
  )
}
