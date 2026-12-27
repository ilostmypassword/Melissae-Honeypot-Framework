import { useState, useEffect, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { fetchRules } from '../api'
import { DecoyTags, SeverityTag } from '../components/Tags'
import LoadError from '../components/LoadError'
import PageTabs from '../components/PageTabs'
import { ALERT_TABS } from './Alerts'
import { every, formatTimestampUTC, mitreUrl } from '../utils'

const REFRESH_INTERVAL = 30_000
const isActive = rule => rule.enabled && !rule.error
const SEVERITIES = ['critical', 'high', 'medium', 'low']
// Trigger and last-run columns only show on wide screens
const COLS = 'md:grid-cols-[72px_1fr_150px_80px_48px_20px] xl:grid-cols-[72px_1fr_170px_88px_56px_72px_170px_20px]'



// Read-only catalog of the YAML detection rules loaded by the rule engine
export default function Rules() {
  const [rules, setRules] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [attempt, setAttempt] = useState(0)
  const retry = () => setAttempt(n => n + 1)
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('')
  const [category, setCategory] = useState('')
  const [showDisabled, setShowDisabled] = useState(true)
  const [expanded, setExpanded] = useState(null)

  useEffect(() => {
    let cancelled = false
    const load = async () => {
      try {
        const data = await fetchRules()
        if (cancelled) return
        setRules(Array.isArray(data) ? data : [])
        setError(null)
      } catch (err) {
        if (!cancelled) setError(err.message)
      } finally {
        if (!cancelled) setLoading(false)
      }
    }
    load()
    const stop = every(load, REFRESH_INTERVAL)
    return () => { cancelled = true; stop() }
  }, [attempt])

  const categories = useMemo(() => [...new Set(rules.flatMap(r => r.category || []))].sort(), [rules])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return rules.filter(r => {
      if (!showDisabled && !r.enabled && !r.error) return false
      if (severity && (r.severity || '').toLowerCase() !== severity) return false
      if (category && !r.category?.includes(category)) return false
      if (!q) return true
      const haystack = [r.id, r.name, r.description, r.mql, r.source_file, r.error, ...(r.category || []), ...(r.tags || []), ...(r.mitre || [])]
        .filter(Boolean).join(' ').toLowerCase()
      return haystack.includes(q)
    })
  }, [rules, query, severity, category, showDisabled])

  if (loading) {
    return (
      <div className="space-y-6 animate-fade-in">
        <div className="skeleton h-7 w-40" />
        <div className="space-y-2">
          {Array.from({ length: 6 }, (_, i) => (
            <div key={i} className="skeleton h-14 rounded-xl" />
          ))}
        </div>
      </div>
    )
  }

  if (error && rules.length === 0) return <LoadError title="Unable to load rules" message={error} onRetry={retry} />

  const enabledCount = rules.filter(isActive).length
  const invalid = rules.filter(r => r.error)
  const disabledCount = rules.length - enabledCount - invalid.length

  return (
    <div className="space-y-6 animate-fade-in">
      {/* Header */}
      <PageTabs title="Alerts" tabs={ALERT_TABS} />
      {error && <LoadError stale message={error} onRetry={retry} />}
      <div className="flex items-end justify-between flex-wrap gap-3">
        <div>
          <p className="text-xs text-text-muted">
            {rules.length} rules · {enabledCount} enabled
            {disabledCount > 0 && `, ${disabledCount} disabled`}
            {invalid.length > 0 && <span className="text-verdict-malicious">, {invalid.length} invalid</span>}
          </p>
        </div>
        <p className="text-xs text-text-muted">
          Read-only · defined in <code className="font-mono text-text-secondary">rules/*.yml</code>
        </p>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <input
          type="search"
          aria-label="Filter rules"
          value={query}
          onChange={e => setQuery(e.target.value)}
          placeholder="Filter by id, name, decoy, MQL, tag or MITRE technique…"
          className="flex-1 min-w-[220px] bg-surface-secondary border border-border rounded-lg px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-border-light"
        />
        <div className="flex bg-surface-secondary rounded-lg border border-border p-0.5">
          {['', ...SEVERITIES].map(s => (
            <button
              key={s || 'all'}
              onClick={() => setSeverity(s)}
              aria-pressed={severity === s}
              className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                severity === s ? 'bg-surface-hover text-text-primary' : 'text-text-muted hover:text-text-secondary'
              }`}
            >
              {s ? s.charAt(0).toUpperCase() + s.slice(1) : 'All'}
            </button>
          ))}
        </div>
        <select
          value={category}
          onChange={e => setCategory(e.target.value)}
          className="px-2.5 py-1.5 bg-surface-secondary border border-border rounded-lg text-text-primary text-xs focus:border-border-light outline-none"
          aria-label="Category"
        >
          <option value="">All categories</option>
          {categories.map(c => <option key={c} value={c}>{c.toUpperCase()}</option>)}
        </select>
        <label className="flex items-center gap-2 text-xs text-text-secondary cursor-pointer select-none">
          <input
            type="checkbox"
            checked={showDisabled}
            onChange={e => setShowDisabled(e.target.checked)}
            className="accent-accent"
          />
          Show disabled
        </label>
      </div>

      {/* Rule list */}
      {rules.length === 0 ? (
        <div className="glass-card p-12 text-center">
          <p className="text-text-secondary">No rules loaded</p>
          <p className="text-sm text-text-muted mt-1">
            Add YAML rules to <code className="text-accent">rules/</code> on the manager
          </p>
        </div>
      ) : filtered.length === 0 ? (
        <div className="glass-card p-8 text-center text-sm text-text-muted">No rule matches these filters</div>
      ) : (
        <div className="glass-card overflow-hidden">
          <div className={`hidden md:grid ${COLS} gap-4 px-4 py-2.5 border-b border-border text-[11px] font-medium text-text-muted`}>
            <span>ID</span>
            <span>Rule</span>
            <span>Category</span>
            <span>Severity</span>
            <span className="text-right">Score</span>
            <span className="hidden xl:block">Trigger</span>
            <span className="hidden xl:block">Last triggered</span>
            <span />
          </div>
          {filtered.map(rule => (
            <RuleRow
              key={rule.source_file || rule.id}
              rule={rule}
              category={category}
              open={expanded === rule.source_file}
              onToggle={() => setExpanded(expanded === rule.source_file ? null : rule.source_file)}
            />
          ))}
        </div>
      )}
    </div>
  )
}

function RuleRow({ rule, category, open, onToggle }) {
  const navigate = useNavigate()
  const disabled = !rule.enabled && !rule.error

  return (
    <div className={`border-b border-border/60 last:border-b-0 ${disabled ? 'opacity-55' : ''}`}>
      <button
        onClick={onToggle}
        aria-expanded={open}
        className={`w-full text-left grid grid-cols-[1fr_auto] ${COLS} gap-x-4 gap-y-1 items-center px-4 py-3 hover:bg-surface-hover/40 transition-colors`}
      >
        <span className="flex flex-wrap items-center gap-2 min-w-0">
          <span className="font-mono text-xs text-accent-hover">{rule.id}</span>
          <span className="md:hidden min-w-0 max-w-full"><DecoyTags decoys={rule.category} first={category} max={1} /></span>
        </span>
        <span className="min-w-0 order-first md:order-none col-span-2 md:col-span-1 flex items-center gap-2">
          <span className="text-sm text-text-primary truncate">{rule.name || rule.id}</span>
          {disabled && (
            <span className="shrink-0 px-1.5 py-0.5 rounded text-[11px] font-medium bg-gray-500/15 text-gray-400">
              Disabled
            </span>
          )}
          {rule.error && (
            <span className="shrink-0 px-1.5 py-0.5 rounded text-[11px] font-medium bg-verdict-malicious/15 text-verdict-malicious">
              Not evaluated
            </span>
          )}
        </span>
        <span className="hidden md:block min-w-0"><DecoyTags decoys={rule.category} first={category} max={1} /></span>
        <span className="justify-self-end md:justify-self-auto"><SeverityTag severity={rule.severity} /></span>
        <span className={`hidden md:block text-right text-sm tabular-nums text-text-primary`}>
          +{rule.score}
        </span>
        <span className="hidden xl:block font-mono text-[11px] text-text-secondary">
          ≥{rule.threshold} / {rule.group_by}
        </span>
        <span className="hidden xl:block text-[11px] text-text-muted truncate">
          {rule.last_triggered_at ? formatTimestampUTC(rule.last_triggered_at) : 'Never'}
        </span>
        <svg
          width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"
          className={`hidden md:block text-text-muted transition-transform ${open ? 'rotate-180' : ''}`}
        >
          <path d="M6 9l6 6 6-6" />
        </svg>
      </button>

      {open && (
        <div className="px-4 pb-4 pt-1 space-y-4 animate-fade-in">
          {rule.error && (
            <p className="text-sm text-verdict-malicious [overflow-wrap:anywhere]">
              This rule never runs: {rule.error}. Fix <code className="font-mono">rules/{rule.source_file}</code> on the manager.
            </p>
          )}
          {rule.description && (
            <p className="text-sm text-text-secondary leading-relaxed max-w-3xl">{String(rule.description).trim()}</p>
          )}

          <div>
            <p className="text-[11px] text-text-muted font-medium mb-1.5">MQL query</p>
            <pre className="bg-surface-tertiary border border-border rounded-lg px-3 py-2.5 text-xs font-mono text-text-primary whitespace-pre-wrap break-all">
              {String(rule.mql || '').trim()}
            </pre>
          </div>

          <div>
            <p className="text-[11px] text-text-muted font-medium mb-1.5">Category (decoys watched)</p>
            <DecoyTags decoys={rule.category} />
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-x-4 gap-y-3 text-xs">
            <Info label="Severity" value={<SeverityTag severity={rule.severity} />} />
            <Info label="Score" value={<span className="tabular-nums">+{rule.score}</span>} />
            <Info label="Threshold" value={`≥ ${rule.threshold} per ${rule.group_by}`} />
            <Info label="Schedule" value={rule.schedule || '—'} />
            <Info label="Lookback" value={rule.lookback || '—'} />
            <Info label="Source" value={rule.source_file} />
            <Info label="Last run" value={rule.last_run_at ? formatTimestampUTC(rule.last_run_at) : 'Never'} />
            <Info label="Last triggered" value={rule.last_triggered_at ? formatTimestampUTC(rule.last_triggered_at) : 'Never'} />
            <Info label="Last alerts" value={rule.last_alerts_emitted ?? '—'} />
            <Info label="Groups hit" value={rule.last_groups_triggered ?? '—'} />
          </div>

          {(rule.tags?.length > 0 || rule.mitre?.length > 0) && (
            <div className="flex flex-wrap items-center gap-1.5">
              {rule.mitre?.map(t => (
                <a
                  key={t}
                  href={mitreUrl(t)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold bg-verdict-malicious/10 text-verdict-malicious hover:bg-verdict-malicious/20 transition-colors"
                >
                  {t}
                </a>
              ))}
              {rule.tags?.map(t => (
                <span key={t} className="px-2 py-0.5 rounded-md text-[10px] font-semibold bg-surface-hover text-text-secondary">
                  {t}
                </span>
              ))}
            </div>
          )}

          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => navigate(`/alerts?rule_id=${encodeURIComponent(rule.id)}`)}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-accent/10 text-accent-hover hover:bg-accent/20 transition-colors"
            >
              View alerts
            </button>
            {rule.mql && (
              <button
                onClick={() => navigate(`/search?q=${encodeURIComponent(String(rule.mql).trim())}`)}
                className="px-3 py-1.5 rounded-lg text-xs font-semibold text-text-secondary border border-border hover:text-text-primary hover:bg-surface-hover/50 transition-colors"
              >
                Run query in Search
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

function Info({ label, value }) {
  return (
    <div className="flex flex-col gap-1 min-w-0">
      <span className="text-[11px] text-text-muted font-medium">{label}</span>
      <span className="font-mono text-[11px] text-text-secondary truncate">{value}</span>
    </div>
  )
}
