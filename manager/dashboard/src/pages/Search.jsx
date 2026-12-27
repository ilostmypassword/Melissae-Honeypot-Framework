import { useState, useEffect, useMemo, Fragment } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { fetchLogs, logsExportUrl, searchLogs } from '../api'
import { ProtocolTag } from '../components/Tags'
import PageTabs from '../components/PageTabs'
import IpLink from '../components/IpLink'
import Password from '../components/Password'
import { useScope } from '../context/ScopeContext'
import { formatLogTimestampUTC, formatNumber, mqlTerm, rowLink } from '../utils'

const PAGE_SIZES = [50, 100, 250, 500]
const FIELDS = ['protocol', 'ip', 'action', 'user', 'password', 'path', 'user-agent', 'status', 'kind', 'cve', 'client', 'bait', 'body', 'sha256', 'file_type', 'port', 'date', 'hour', 'sensor']
const REFINABLE = new Set([...FIELDS, 'sensor_id'])
const EXAMPLES = [
  'protocol:ssh AND action:successful AND NOT kind:command',
  'cve:CVE',
  'protocol:http AND NOT path:/',
  'user:root OR user:admin',
  'action:wget OR action:curl',
  '(protocol:mysql OR protocol:redis) AND kind:command',
]
const OPTIONAL_COLUMNS = [
  { key: 'user', label: 'User', className: 'max-w-[220px] truncate' },
  { key: 'password', label: 'Password', className: 'max-w-[220px] truncate' },
  { key: 'path', label: 'Path', className: 'max-w-[220px] truncate' },
  { key: 'user-agent', label: 'User-Agent', className: 'max-w-[220px] truncate' },
  { key: 'client', label: 'MCP client', className: 'max-w-[220px] truncate' },
  { key: 'body', label: 'Request body', className: 'max-w-[220px] truncate' },
  { key: 'file_type', label: 'File type', className: 'whitespace-nowrap' },
  { key: 'sha256', label: 'SHA-256', className: 'max-w-[160px] truncate' },
  { key: 'cve', label: 'CVE', className: 'text-verdict-malicious font-semibold whitespace-nowrap' },
]


const MAX_SEARCH_SKIP = 100_000

export default function Search() {
  const { params: scopeParams } = useScope()
  const [searchParams, setSearchParams] = useSearchParams()
  const q = searchParams.get('q') || ''
  const logId = searchParams.get('log_id') || ''
  const pageSize = PAGE_SIZES.includes(Number(searchParams.get('size'))) ? Number(searchParams.get('size')) : 100
  const maxPage = Math.floor(MAX_SEARCH_SKIP / pageSize)
  const page = Math.min(maxPage, Math.max(0, parseInt(searchParams.get('page') || '0', 10) || 0))
  const order = searchParams.get('order') === 'asc' ? 'asc' : 'desc'

  const [draft, setDraft] = useState(q)
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [expanded, setExpanded] = useState(null)
  const [showHelp, setShowHelp] = useState(false)

  useEffect(() => { setDraft(q) }, [q])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    setExpanded(null)
    const request = logId
      ? fetchLogs({ log_id: logId }).then(rows => ({ total: rows.length, results: rows, terms: [] }))
      : searchLogs({ q, ...scopeParams, limit: pageSize, skip: page * pageSize, order })
    request
      .then(r => {
        if (cancelled) return
        const last = Math.max(0, Math.min(Math.ceil((r.total || 0) / pageSize) - 1, maxPage))
        if (!logId && page > last) update({ page: last || '' }, { replace: true })
        else setResult(r)
      })
      .catch(err => {
        if (cancelled) return
        setResult(null)
        setError(err.message)
      })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [q, logId, page, pageSize, order, scopeParams, attempt]) // eslint-disable-line react-hooks/exhaustive-deps

  const update = (patch, options) => {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev)
      for (const [k, v] of Object.entries(patch)) {
        if (v === '' || v == null) next.delete(k)
        else next.set(k, String(v))
      }
      return next
    }, options)
  }

  const submit = e => {
    e?.preventDefault()
    if (draft.trim() === q && page === 0 && !logId) setAttempt(n => n + 1)
    else update({ q: draft.trim(), page: '', log_id: '' })
  }

  const refine = (key, value, exclude) => {
    const term = `${exclude ? 'NOT ' : ''}${mqlTerm(key, value)}`
    const base = logId ? '' : q
    update({ q: base ? `${/\bOR\b/i.test(base) ? `(${base})` : base} AND ${term}` : term, page: '', log_id: '' })
  }

  const rows = result?.results || []
  const total = result?.total || 0
  const pages = Math.max(1, Math.min(Math.ceil(total / pageSize), maxPage + 1))
  const columns = useMemo(
    () => OPTIONAL_COLUMNS.filter(c => rows.some(r => String(r[c.key] ?? '').trim() || (c.key === 'password' && c.key in r))),
    [rows],
  )
  const terms = result?.terms || []

  return (
    <div className="space-y-5 animate-fade-in">
      <PageTabs title="Search">
        <button onClick={() => setShowHelp(v => !v)} aria-expanded={showHelp} className="text-xs text-text-muted hover:text-text-primary transition-colors">
          {showHelp ? 'Hide syntax' : 'Query syntax'}
        </button>
      </PageTabs>

      <form onSubmit={submit} className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center">
        <input
          type="text"
          value={draft}
          onChange={e => setDraft(e.target.value)}
          maxLength={2000}
          autoFocus
          aria-label="Search query"
          spellCheck={false}
          placeholder="protocol:ssh AND action:failed — empty to list every event in scope"
          className="flex-1 min-w-0 px-4 py-2.5 bg-surface-secondary border border-border rounded-lg text-text-primary placeholder-text-muted text-sm font-mono focus:border-border-light outline-none"
        />
        <div className="flex gap-2">
          <button type="submit" className="btn-primary flex-1 sm:flex-none px-5 py-2.5 text-sm">
            Search
          </button>
          {!logId && total > 0 && (
            <a
              href={logsExportUrl({ q, ...scopeParams })}
              className="btn flex-1 sm:flex-none px-4 py-2.5 text-sm whitespace-nowrap"
              title="Download every matching event as JSON (up to 200,000)"
            >
              Export JSON <span className="text-text-muted tabular-nums">{formatNumber(Math.min(total, 200_000))}</span>
            </a>
          )}
        </div>
      </form>

      {showHelp && (
        <div className="glass-card p-4 text-xs text-text-secondary space-y-2">
          <p>
            <code className="text-accent">field:value</code> matches when the field contains the value (case-insensitive),{' '}
            <code className="text-accent">field:=value</code> when it is exactly the value.
            A bare word searches every field. Combine with <code className="text-accent">AND</code>, <code className="text-accent">OR</code>,{' '}
            <code className="text-accent">NOT</code> and parentheses; quote values with spaces.
          </p>
          <p>Fields: {FIELDS.map(f => <code key={f} className="mr-2 text-text-primary">{f}</code>)}</p>
          <div className="flex flex-wrap gap-2">
            {EXAMPLES.map(ex => (
              <button key={ex} onClick={() => update({ q: ex, page: '', log_id: '' })} className="px-2 py-1 rounded bg-surface-tertiary border border-border font-mono text-[11px] hover:border-accent/50">
                {ex}
              </button>
            ))}
          </div>
          <p className="text-text-muted">The sensor and period selected in the scope bar also apply.</p>
        </div>
      )}

      {!loading && result?.notice && (
        <p role="note" className="text-xs text-verdict-suspicious">{result.notice}</p>
      )}

      {logId && (
        <div className="text-xs text-text-muted">
          Showing the event that triggered an alert. <button onClick={() => update({ log_id: '' })} className="text-accent hover:underline">Back to search</button>
        </div>
      )}

      <div className="glass-card overflow-hidden">
        <div className="flex flex-wrap items-center gap-3 px-4 py-2.5 border-b border-border bg-surface-tertiary/40 text-[11px] text-text-muted">
          <span className="font-mono" role="status">
            {loading ? 'Searching…' : error ? <span className="text-verdict-malicious">{error}</span> : `${formatNumber(total)} event${total === 1 ? '' : 's'}`}
          </span>
          <span className="flex-1" />
          {!logId && (
            <>
              <button onClick={() => update({ order: order === 'desc' ? 'asc' : '', page: '' })} className="hover:text-text-primary">
                {order === 'desc' ? 'Newest first ↓' : 'Oldest first ↑'}
              </button>
              <select
                value={pageSize}
                onChange={e => update({ size: e.target.value === '100' ? '' : e.target.value, page: '' })}
                className="bg-surface-tertiary border border-border rounded px-1.5 py-0.5 text-[11px] text-text-primary"
                aria-label="Page size"
              >
                {PAGE_SIZES.map(n => <option key={n} value={n}>{n} / page</option>)}
              </select>
              <Pager page={page} pages={pages} onPage={p => update({ page: p || '' })} />
            </>
          )}
        </div>

        {rows.length === 0 && !loading ? (
          <div className="px-6 py-14 text-center text-text-muted text-sm">
            {error ? 'The query failed. Check its syntax, or press Search to try again.' : 'No event matches — widen the period in the scope bar or adjust the query.'}
          </div>
        ) : (
          <div className={`overflow-x-auto ${loading ? 'opacity-60' : ''}`}>
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-border text-[11px] text-text-muted">
                  <th className="px-3 py-2 text-left">Time (UTC)</th>
                  <th className="px-3 py-2 text-left">Sensor</th>
                  <th className="px-3 py-2 text-left">Protocol</th>
                  <th className="px-3 py-2 text-left">IP</th>
                  {columns.map(c => <th key={c.key} className="px-3 py-2 text-left">{c.label}</th>)}
                  <th className="px-3 py-2 text-left">Action</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r, i) => (
                  <Fragment key={i}>
                    <tr
                      {...rowLink(() => setExpanded(expanded === i ? null : i))}
                      aria-expanded={expanded === i}
                      className={`row-link border-b border-border/30 transition-colors ${expanded === i ? 'bg-surface-hover/40' : 'hover:bg-surface-hover/20'}`}
                    >
                      <td className="px-3 py-2 font-mono text-text-secondary whitespace-nowrap">{formatLogTimestampUTC(r).replace(' UTC', '')}</td>
                      <td className="px-3 py-2 text-text-muted whitespace-nowrap">{r.sensor_id || '—'}</td>
                      <td className="px-3 py-2"><ProtocolTag protocol={r.protocol} /></td>
                      <td className="px-3 py-2 whitespace-nowrap"><IpLink ip={r.ip} trusted={r.trusted} /></td>
                      {columns.map(c => (
                        <td key={c.key} className={`px-3 py-2 text-text-secondary ${c.className || ''}`} title={r[c.key] || ''}>
                          {c.key === 'password' && c.key in r && !r.password.trim()
                            ? <Password value={r.password} />
                            : <Highlight text={r[c.key]} terms={terms} />}
                        </td>
                      ))}
                      <td className="px-3 py-2 text-text-primary min-w-[240px]">
                        <div className="line-clamp-4 break-all"><Highlight text={r.action} terms={terms} /></div>
                      </td>
                    </tr>
                    {expanded === i && (
                      <tr className="border-b border-border/30 bg-surface-tertiary/30">
                        <td colSpan={5 + columns.length} className="px-5 py-3">
                          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-[11px]">
                            {Object.entries(r).map(([k, v]) => (
                              <Fragment key={k}>
                                <dt className="text-text-muted font-mono">{k}</dt>
                                <dd className="group text-text-primary font-mono break-all whitespace-pre-wrap">
                                  {k === 'password' ? <Password value={v} /> : typeof v === 'object' ? JSON.stringify(v) : String(v)}
                                  {REFINABLE.has(k) && !mqlTerm(k, v).endsWith(':') && (
                                    <span className="ml-2 inline-flex gap-1 align-middle font-sans opacity-60 group-hover:opacity-100 focus-within:opacity-100">
                                      <button className="btn-row !py-0" onClick={() => refine(k, v, false)} title={`Only events with this ${k}`}>Only</button>
                                      <button className="btn-row !py-0" onClick={() => refine(k, v, true)} title={`Hide events with this ${k}`}>Exclude</button>
                                    </span>
                                  )}
                                </dd>
                              </Fragment>
                            ))}
                          </dl>
                          {r.ip && (
                            <Link to={`/attackers/${encodeURIComponent(r.ip)}`} className="inline-block mt-2 text-[11px] font-semibold text-accent hover:text-accent-hover">
                              Open attacker profile →
                            </Link>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {!logId && pages > 1 && (
          <div className="flex justify-end px-4 py-2.5 border-t border-border/50">
            <Pager page={page} pages={pages} onPage={p => update({ page: p || '' })} />
          </div>
        )}
      </div>
    </div>
  )
}


function Pager({ page, pages, onPage }) {
  if (pages <= 1) return null
  const btn = 'px-2 py-0.5 rounded border border-border text-[11px] disabled:opacity-30 hover:text-text-primary hover:border-border-light'
  return (
    <div className="flex items-center gap-1.5 text-[11px]">
      <button className={btn} disabled={page === 0} onClick={() => onPage(0)} aria-label="First page">«</button>
      <button className={btn} disabled={page === 0} onClick={() => onPage(page - 1)} aria-label="Previous page">‹</button>
      <span className="font-mono px-1">{page + 1} / {formatNumber(pages)}</span>
      <button className={btn} disabled={page >= pages - 1} onClick={() => onPage(page + 1)} aria-label="Next page">›</button>
    </div>
  )
}


function Highlight({ text, terms }) {
  if (text == null || text === '') return <span className="text-text-muted">—</span>
  const str = String(text)
  const clean = (terms || []).map(t => String(t).trim()).filter(Boolean)
  if (clean.length === 0) return <>{str}</>
  const rx = new RegExp(`(${clean.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi')
  const lower = new Set(clean.map(t => t.toLowerCase()))
  return (
    <>
      {str.split(rx).map((part, i) => (lower.has(part.toLowerCase())
        ? <mark key={i} className="bg-accent/20 text-accent-hover px-0.5 rounded">{part}</mark>
        : <span key={i}>{part}</span>))}
    </>
  )
}
