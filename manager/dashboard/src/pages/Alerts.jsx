import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { fetchAlertAttackers, fetchAlertCounts, fetchAlerts, fetchNotes, fetchRules, updateAlertsBulk } from '../api'
import { SeverityDot, SeverityTag, AlertStatusTag, ProtocolTag, VerdictTag } from '../components/Tags'
import IpLink from '../components/IpLink'
import PageTabs from '../components/PageTabs'
import LoadError from '../components/LoadError'
import { useScope } from '../context/ScopeContext'
import { useLatestRequest } from '../hooks'
import { buildAttackers, buildGroups, idsToChange, lastSeen, sortRows } from '../alertGroups'
import { every, formatNumber, formatTimestampUTC, isIpAddress, mqlTerm, parseTimestampValue, sameUTCDate, timeAgo, timestampToMs } from '../utils'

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
  ['e', 'Expand / collapse row'],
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
const RULES_SHOWN = 3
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
  { label: 'Attacker', value: 'attacker', title: 'One row per attacker' },
  { label: 'Rule', value: 'rule', title: 'One row per rule and attacker' },
  { label: 'Flat', value: 'flat', title: 'One row per alert' },
]
const SORTS = [
  { label: 'Priority', value: 'priority', title: 'New first, then the most severe, then the latest' },
  { label: 'Recent', value: 'recent', title: 'New first, then the latest' },
]
const pick = (options, value) => (options.some(o => o.value === value) ? value : options[0].value)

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

const rowKey = row => row.key ?? row._id
const rowIds = row => row.ids ?? [row._id]
const rowMembers = row => row.members ?? [row]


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
  const ipFilter = searchParams.get('ip') ?? ''
  const viewMode = pick(VIEW_MODES, searchParams.get('view'))
  const sort = pick(SORTS, searchParams.get('sort'))
  const [selected, setSelected] = useState(new Set())
  const [expanded, setExpanded] = useState(new Set())
  const [alertCounts, setAlertCounts] = useState(null)
  const [attackerTotals, setAttackerTotals] = useState(null)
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
    if (ipFilter) filters.ip = ipFilter
    const requested = JSON.stringify(filters)
    try {
      const [data, counts, totals, noteMap] = await Promise.all([
        fetchAlerts({ ...filters, limit: FETCH_LIMIT }),
        fetchAlertCounts(filters).catch(() => null),
        fetchAlertAttackers({ ...filters, limit: FETCH_LIMIT }).catch(() => null),
        fetchNotes().catch(() => null),
      ])
      if (!isCurrent()) return
      setAlerts(data)
      setAlertCounts(counts)
      setAttackerTotals(totals)
      if (noteMap) setNotes(noteMap)
      shownFilters.current = requested
      setLoaded(true)
      setError(null)
    } catch (err) {
      if (!isCurrent()) return
      if (shownFilters.current !== requested) {
        setAlerts([])
        setAlertCounts(null)
        setAttackerTotals(null)
        setLoaded(false)
      }
      setError(err.message)
    } finally {
      if (isCurrent()) {
        setLoading(false)
        setFetching(false)
      }
    }
  }, [statusFilter, severityFilter, ruleFilter, ipFilter, scopeParams, startRequest])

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
      for (const k of ['status', 'severity', 'rule_id', 'ip']) next.delete(k)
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
  const allRows = useMemo(() => {
    if (viewMode === 'flat') return sortRows(alerts, sort)
    const groups = buildGroups(alerts)
    return sortRows(viewMode === 'attacker' ? buildAttackers(groups) : groups, sort)
  }, [alerts, viewMode, sort])
  const freshRows = useMemo(() => allRows.filter(row => isFresh(lastSeen(row))), [allRows, isFresh])
  const rows = onlySinceVisit ? freshRows : allRows
  const totalsByIp = useMemo(
    () => new Map((attackerTotals?.attackers || []).map(a => [a.ip, a])),
    [attackerTotals],
  )

  useEffect(() => {
    const visibleIds = new Set(alerts.map(a => a._id))
    setSelected(prev => {
      const next = new Set([...prev].filter(id => visibleIds.has(id)))
      return next.size === prev.size ? prev : next
    })
  }, [alerts])

  useEffect(() => {
    const visibleKeys = new Set(rows.flatMap(row => [row.key, ...(row.groups || []).map(g => g.key)]))
    setExpanded(prev => {
      const next = new Set([...prev].filter(key => visibleKeys.has(key)))
      return next.size === prev.size ? prev : next
    })
  }, [rows])

  // The queue of a single attacker opens on its rules
  useEffect(() => {
    if (ipFilter) setExpanded(prev => new Set(prev).add(ipFilter))
  }, [ipFilter])

  const stats = {
    total: alertCounts?.total ?? alerts.length,
    new: alertCounts?.new ?? alerts.filter(a => a.status === 'new').length,
    acknowledged: alertCounts?.acknowledged ?? alerts.filter(a => a.status === 'acknowledged').length,
    critical: alertCounts?.severity?.critical ?? alerts.filter(a => a.severity === 'critical').length,
  }
  const truncated = alerts.length >= FETCH_LIMIT && stats.total > alerts.length
  const rowTotal = (viewMode === 'attacker' ? attackerTotals?.total : alertCounts?.groups) ?? allRows.length
  const missingRows = truncated && viewMode === 'attacker' ? Math.max(0, rowTotal - allRows.length) : 0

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
  const toggleAll = () => {
    const allIds = rows.flatMap(rowIds)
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

  const setSelectedTo = status => bulkSet(idsToChange(alerts.filter(a => selected.has(a._id)), status), status)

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
  }, [rows, focusKey, focusIdx])

  useEffect(() => {
    if (focusKey == null) return
    tableRef.current?.querySelector('tr.is-focused')?.scrollIntoView({ block: 'nearest' })
  }, [focusKey, shown])

  const openLogs = row => {
    const query = row.groups ? row.ip && mqlTerm('ip', row.ip) : row.members ? groupSearchQuery(row) : alertSearchQuery(row)
    if (query) navigate(`/search?q=${encodeURIComponent(query)}`)
  }

  const keyHandler = useRef(null)
  keyHandler.current = e => {
    if (e.ctrlKey || e.metaKey || e.altKey || isTypingTarget(e.target)) return
    if (document.querySelector('[role="dialog"]') && !showHelp) return
    const row = focusIdx >= 0 ? rows[focusIdx] : null
    const setTarget = status => {
      if (selected.size > 0) setSelectedTo(status)
      else if (row) bulkSet(idsToChange(rowMembers(row), status), status)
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
      toggleSelectedMany(rowIds(row))
    } else if (key === 'a') {
      setTarget('acknowledged')
    } else if (key === 'r') {
      setTarget('resolved')
    } else if (key === 'u') {
      setTarget('new')
    } else if (key === 'z') {
      undoLast()
    } else if (key === 'e' && row?.key) {
      toggleExpanded(row.key)
    } else if ((key === 'o' || key === 'Enter') && row?.ip) {
      navigate(`/attackers/${encodeURIComponent(row.ip)}`)
    } else if (key === 'l' && row) {
      openLogs(row)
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

  const navigateLogsForAlert = alert => {
    if (alert?.log_id && /^[A-Fa-f0-9]+$/.test(alert.log_id)) {
      navigate(`/search?log_id=${encodeURIComponent(alert.log_id)}`)
      return
    }
    const query = alertSearchQuery(alert)
    if (query) navigate(`/search?q=${encodeURIComponent(query)}`)
  }

  const allSelected = rows.length > 0 && rows.every(row => rowIds(row).every(id => selected.has(id)))

  const groupProps = g => ({
    group: g,
    expanded: expanded.has(g.key),
    allSelected: g.ids.every(id => selected.has(id)),
    busy,
    onToggleExpand: () => toggleExpanded(g.key),
    onToggleSelect: () => toggleSelectedMany(g.ids),
    onToggleMember: toggleSelected,
    onLogs: () => openLogs(g),
    onNavigateAlertLogs: navigateLogsForAlert,
    onStatus: status => bulkSet(idsToChange(g.members, status), status),
    memberSelected: selected,
    onMemberStatus: (id, status) => bulkSet([id], status),
  })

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
                <span className="text-text-primary font-medium tabular-nums">{formatNumber(stats.total)}</span> alert{stats.total === 1 ? '' : 's'} {viewMode === 'attacker' ? 'from' : 'in'}{' '}
                <span className="text-text-primary font-medium tabular-nums">{formatNumber(rowTotal)}</span> {viewMode === 'attacker' ? 'attacker' : 'group'}{rowTotal === 1 ? '' : 's'}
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
                  : freshRows.length > 0
                    ? 'border-border text-text-primary hover:border-border-light'
                    : 'border-border text-text-muted hover:text-text-secondary'
              }`}
              title={`Last visit: ${formatTimestampUTC(new Date(lastVisit).toISOString())}`}
            >
              {freshRows.length > 0 && <span className="inline-block w-1.5 h-1.5 rounded-full bg-verdict-malicious mr-1.5 align-middle" aria-hidden="true" />}
              {freshRows.length} since your last visit · {timeAgo(new Date(lastVisit).toISOString())}
            </button>
          )}
        </div>
        {selected.size > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-text-muted">{selected.size} selected</span>
            <button
              disabled={busy}
              onClick={() => setSelectedTo('acknowledged')}
              className="btn"
            >
              Acknowledge
            </button>
            <button
              disabled={busy}
              onClick={() => setSelectedTo('resolved')}
              className="btn"
            >
              Resolve
            </button>
            <button
              disabled={busy}
              onClick={() => setSelectedTo('new')}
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
        <FilterPills label="View"     options={VIEW_MODES}        value={viewMode}       onChange={v => setParam('view', v, 'attacker')} />
        <FilterPills label="Sort"     options={SORTS}             value={sort}           onChange={v => setParam('sort', v, 'priority')} />
        <FilterPills label="Status"   options={STATUS_FILTERS}    value={statusFilter}   onChange={v => setParam('status', v, DEFAULT_STATUS)} />
        <FilterPills label="Severity" options={SEVERITY_FILTERS}  value={severityFilter} onChange={v => setParam('severity', v)} />
        <div className="flex items-center gap-1.5 min-w-0 max-w-full">
          <span className="text-xs text-text-muted">Rule</span>
          <select
            value={ruleFilter}
            onChange={e => setParam('rule_id', e.target.value)}
            aria-label="Rule"
            className="min-w-0 flex-1 lg:flex-none max-w-full lg:max-w-[260px] px-2.5 py-1.5 bg-surface-secondary border border-border rounded-lg text-text-primary text-xs focus:border-border-light outline-none transition-colors"
          >
            <option value="">All rules</option>
            {ruleOptions.map(([id, name]) => (
              <option key={id} value={id}>{name}</option>
            ))}
          </select>
        </div>
        <IpFilter key={ipFilter} value={ipFilter} onChange={v => setParam('ip', v)} />
      </div>


      <div className={`glass-card overflow-hidden transition-opacity ${fetching && loaded ? 'opacity-60' : ''}`} aria-busy={fetching} ref={tableRef}>
        {truncated && (
          <div className="px-4 py-2 border-b border-border/50 bg-surface-tertiary/40 text-[11px] text-text-muted font-mono">
            Showing latest {formatNumber(alerts.length)} of {formatNumber(stats.total)} matching alerts. Counters include all matches; narrow the period, severity, rule or IP to reach the others.
            {missingRows > 0 && ` ${formatNumber(missingRows)} attacker${missingRows > 1 ? 's' : ''} with only older alerts ${missingRows > 1 ? 'are' : 'is'} not listed.`}
          </div>
        )}
        {rows.length === 0 ? (
          <div className="px-6 py-12 text-center text-text-muted text-sm">
            {!loaded ? 'Alerts could not be loaded.'
              : onlySinceVisit ? 'Nothing new since your last visit.'
                : statusFilter === DEFAULT_STATUS && !severityFilter && !ruleFilter && !ipFilter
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
                      checked={allSelected}
                      onChange={toggleAll}
                      className="accent-accent"
                      aria-label="Select all"
                    />
                  </th>
                  {viewMode !== 'flat' && <th className="px-2 py-2.5 w-6" />}
                  <th className="th">
                    {viewMode === 'flat' ? 'Time (UTC)' : 'Last seen (UTC)'}
                  </th>
                  <th className="th">Severity</th>
                  {viewMode === 'attacker' ? (
                    <>
                      <th className="th">Attacker</th>
                      <th className="th">Verdict</th>
                      <th className="th w-full min-w-[220px]">Rules</th>
                    </>
                  ) : (
                    <>
                      <th className="th min-w-[180px]">Rule</th>
                      <th className="th">Source IP</th>
                    </>
                  )}
                  {viewMode === 'flat' ? (
                    <>
                      <th className="th">Protocol</th>
                      <th className="th">Action</th>
                    </>
                  ) : (
                    <th className="th">{viewMode === 'attacker' ? 'Alerts' : 'Count'}</th>
                  )}
                  <th className="th">Status</th>
                  <th className="th text-right"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, shown).map((row, idx) => {
                  const common = {
                    idx,
                    focused: idx === focusIdx,
                    fresh: isFresh(lastSeen(row)),
                    note: notes[row.ip]?.text,
                    onFocus: () => focusRow(idx),
                  }
                  if (viewMode === 'attacker') {
                    const totals = totalsByIp.get(row.ip)
                    return (
                      <AttackerRows
                        key={row.key}
                        {...common}
                        {...groupProps(row)}
                        totals={totals}
                        older={truncated && totals ? Math.max(0, totals.count - row.ids.length) : 0}
                        onShowAll={() => setParam('ip', row.ip)}
                        groupProps={groupProps}
                      />
                    )
                  }
                  if (viewMode === 'rule') return <GroupRows key={row.key} {...common} {...groupProps(row)} />
                  return (
                    <FlatRow
                      key={row._id}
                      {...common}
                      alert={row}
                      selected={selected.has(row._id)}
                      busy={busy}
                      onToggle={() => toggleSelected(row._id)}
                      onNavigateLogs={navigateLogsForAlert}
                      onStatus={(id, status) => bulkSet([id], status)}
                    />
                  )
                })}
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
            title={o.title}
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

function IpFilter({ value, onChange }) {
  const [text, setText] = useState(value)
  const ip = text.trim()
  const invalid = ip !== '' && !isIpAddress(ip)
  const apply = () => { if (!invalid && ip !== value) onChange(ip) }
  return (
    <form className="flex items-center gap-1.5 min-w-0" onSubmit={e => { e.preventDefault(); apply() }}>
      <label htmlFor="alert-ip" className="text-xs text-text-muted">IP</label>
      <div className="relative">
        <input
          id="alert-ip"
          value={text}
          onChange={e => setText(e.target.value)}
          placeholder="Any"
          spellCheck={false}
          autoComplete="off"
          aria-invalid={invalid}
          title={invalid ? 'Enter a full IPv4 or IPv6 address' : 'Press Enter to filter'}
          className={`w-[150px] pl-2.5 pr-7 py-1.5 bg-surface-secondary border rounded-lg text-text-primary text-xs font-mono outline-none transition-colors ${
            invalid ? 'border-verdict-malicious' : 'border-border focus:border-border-light'
          }`}
        />
        {value && (
          <button
            type="button"
            onClick={() => onChange('')}
            className="absolute right-2 top-1/2 -translate-y-1/2 text-xs text-text-muted hover:text-text-primary"
            aria-label="Show all attackers"
            title="Show all attackers"
          >✕</button>
        )}
      </div>
    </form>
  )
}

function ExpandButton({ expanded, label, onClick }) {
  return (
    <button
      onClick={onClick}
      className="text-text-muted hover:text-text-primary transition-colors"
      title={expanded ? 'Collapse' : 'Expand'}
      aria-label={`${expanded ? 'Collapse' : 'Expand'} ${label}`}
      aria-expanded={expanded}
    >
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"
        className={`transition-transform ${expanded ? 'rotate-90' : ''}`}>
        <polyline points="9 18 15 12 9 6" />
      </svg>
    </button>
  )
}

function CountCell({ row, children }) {
  const active = row.status_counts.new + row.status_counts.acknowledged
  return (
    <td className="px-3 py-2.5">
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span className="text-xs text-text-primary tabular-nums">{formatNumber(row.ids.length)}</span>
        {active > 0 && active !== row.ids.length && (
          <span className="text-[11px] text-text-muted tabular-nums">· {formatNumber(active)} active</span>
        )}
      </span>
      {children}
    </td>
  )
}

// The actions of a row cover every alert behind it
function RowActions({ row, scope, busy, onLogs, onStatus }) {
  return (
    <div className="row-actions flex justify-end gap-0.5">
      {row.ip && (
        <button onClick={onLogs} className="btn-row" title={`Show logs for this ${scope}`}>Logs</button>
      )}
      {row.status === 'new' && (
        <button disabled={busy} onClick={() => onStatus('acknowledged')} className="btn-row" title={`Acknowledge all new alerts of this ${scope}`}>
          Ack
        </button>
      )}
      {row.status !== 'resolved' ? (
        <button disabled={busy} onClick={() => onStatus('resolved')} className="btn-row" title={`Resolve all active alerts of this ${scope}`}>
          Resolve
        </button>
      ) : (
        <button disabled={busy} onClick={() => onStatus('new')} className="btn-row" title={`Re-open all alerts of this ${scope}`}>
          Reopen
        </button>
      )}
    </div>
  )
}

function AttackerRows({
  idx, focused, fresh, note, onFocus,
  group: attacker, totals, older, expanded, allSelected, busy,
  onToggleExpand, onToggleSelect, onLogs, onStatus, onShowAll, groupProps,
}) {
  const hiddenRules = attacker.groups.length - RULES_SHOWN
  const name = attacker.ip || 'unknown source'
  return (
    <>
      <tr data-row={idx} aria-current={focused || undefined} onClick={onFocus} className={`align-top ${rowClass(focused, fresh)}`}>
        <td className="px-3 py-3">
          <input type="checkbox" checked={allSelected} onChange={onToggleSelect} className="accent-accent" aria-label={`Select ${name}`} />
        </td>
        <td className="px-2 py-3"><ExpandButton expanded={expanded} label={name} onClick={onToggleExpand} /></td>
        <td className="px-3 py-3 whitespace-nowrap">
          <TimeCell first={attacker.first_seen} last={attacker.last_seen} />
        </td>
        <td className="px-3 py-3"><SeverityTag severity={attacker.severity} /></td>
        <td className="px-3 py-3">
          {/* A long IPv6 address takes two lines rather than push the actions out of sight */}
          <div className="w-max max-w-[155px]"><IpLink ip={attacker.ip} note={note} className="whitespace-normal break-all" /></div>
        </td>
        <td className="px-3 py-2.5 whitespace-nowrap">
          {totals?.verdict ? (
            <span className="inline-flex items-center gap-2">
              <VerdictTag verdict={totals.verdict} />
              <span className="text-xs text-text-secondary tabular-nums" title="Score of the attacker">{totals.score ?? '—'}</span>
            </span>
          ) : <span className="text-xs text-text-muted">—</span>}
        </td>
        <td className="px-3 py-3">
          <ul className="space-y-1.5">
            {attacker.groups.slice(0, RULES_SHOWN).map((g, i) => (
              <li key={g.key} className="flex items-baseline gap-2 text-[13px] leading-snug" title={`${g.rule_id} · ${g.severity}`}>
                <span className="relative -top-0.5 inline-flex"><SeverityDot severity={g.severity} /></span>
                <span className={i === 0 ? 'text-text-primary' : 'text-text-secondary'}>{g.rule_name}</span>
                {g.ids.length > 1 && <span className="text-[11px] text-text-muted tabular-nums whitespace-nowrap">×{formatNumber(g.ids.length)}</span>}
              </li>
            ))}
            {hiddenRules > 0 && (
              <li className="pl-3.5">
                <button
                  onClick={onToggleExpand}
                  className="text-[11px] text-text-muted hover:text-text-primary whitespace-nowrap"
                  title={attacker.groups.slice(RULES_SHOWN).map(g => g.rule_name).join('\n')}
                >
                  {expanded ? 'Hide the details' : `+${hiddenRules} more rule${hiddenRules > 1 ? 's' : ''}`}
                </button>
              </li>
            )}
          </ul>
        </td>
        <CountCell row={attacker}>
          {older > 0 && (
            <button
              onClick={onShowAll}
              className="block text-[11px] text-text-muted hover:text-text-primary whitespace-nowrap"
              title="These older alerts are not loaded, and the actions of this row leave them as they are. Click to load them."
            >
              +{formatNumber(older)} older
            </button>
          )}
        </CountCell>
        <td className="px-3 py-3"><AlertStatusTag status={attacker.status} /></td>
        <td className="px-3 py-2 text-right">
          <RowActions row={attacker} scope="attacker" busy={busy} onLogs={onLogs} onStatus={onStatus} />
        </td>
      </tr>
      {expanded && attacker.groups.map(g => <GroupRows key={g.key} nested {...groupProps(g)} />)}
    </>
  )
}

// A rule and its alerts: a row of its own, or a line under its attacker
function GroupRows({
  idx, focused, fresh, note, onFocus, nested = false,
  group, expanded, allSelected, busy,
  onToggleExpand, onToggleSelect, onToggleMember,
  onLogs, onNavigateAlertLogs,
  onStatus, memberSelected, onMemberStatus,
}) {
  const rule = (
    <td className="px-3 py-2.5">
      <div className="flex flex-col gap-0.5">
        <span className="text-[13px] text-text-primary">{group.rule_name}</span>
        <span className="text-[11px] text-text-muted tabular-nums">+{group.score} · {group.rule_id}</span>
      </div>
    </td>
  )
  return (
    <>
      <tr
        data-row={idx}
        aria-current={focused || undefined}
        onClick={onFocus}
        className={nested ? 'border-b border-border/30 bg-surface-tertiary/50 hover:bg-surface-hover/40 transition-colors' : rowClass(focused, fresh)}
      >
        <td className={`px-3 py-2.5 ${nested ? 'pl-5' : ''}`}>
          <input
            type="checkbox"
            checked={allSelected}
            onChange={onToggleSelect}
            className="accent-accent"
            aria-label={`Select ${group.rule_name} from ${group.ip || 'unknown source'}`}
          />
        </td>
        <td className="px-2 py-2.5"><ExpandButton expanded={expanded} label={group.rule_name} onClick={onToggleExpand} /></td>
        <td className="px-3 py-2.5 whitespace-nowrap">
          <TimeCell first={group.first_seen} last={group.last_seen} />
        </td>
        <td className="px-3 py-2.5"><SeverityTag severity={group.severity} /></td>
        {nested ? <><td colSpan={2} />{rule}</> : <>{rule}<td className="px-3 py-2.5"><IpLink ip={group.ip} note={note} /></td></>}
        <CountCell row={group} />
        <td className="px-3 py-2.5"><AlertStatusTag status={group.status} /></td>
        <td className="px-3 py-2.5 text-right">
          <RowActions row={group} scope="group" busy={busy} onLogs={onLogs} onStatus={onStatus} />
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
          <td colSpan={nested ? 3 : 2} className="px-3 py-2 text-[11px] text-text-secondary truncate max-w-[280px]" title={m.log?.action}>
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
          <td colSpan={nested ? 10 : 9} className="px-3 py-2 text-center text-[11px] text-text-muted">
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
