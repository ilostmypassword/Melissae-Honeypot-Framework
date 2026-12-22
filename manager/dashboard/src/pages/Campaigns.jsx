import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { fetchCampaigns } from '../api'
import LoadError from '../components/LoadError'
import PageTabs from '../components/PageTabs'
import { ProtocolTag } from '../components/Tags'
import { AttributionTag, CampaignTitle, ConfidenceTag, StageTag, StatusTag, VerdictBar } from '../components/CampaignBits'
import { useScope } from '../context/ScopeContext'
import { countryFlag, formatNumber, formatTimestampUTC, rowLink, timeAgo, timestampToMs } from '../utils'

const PAGE = 50
const SORTS = {
  recent: (a, b) => (timestampToMs(b.last_seen) || 0) - (timestampToMs(a.last_seen) || 0) || a.id - b.id,
  size: (a, b) => b.size - a.size || a.id - b.id,
  score: (a, b) => (b.max_score || 0) - (a.max_score || 0) || b.size - a.size || a.id - b.id,
  growth: (a, b) => (b.joined_24h || 0) - (a.joined_24h || 0) || (timestampToMs(b.last_seen) || 0) - (timestampToMs(a.last_seen) || 0) || a.id - b.id,
}
const STATUS_FILTERS = {
  '': () => true,
  live: c => c.status === 'new' || c.status === 'active',
  new: c => c.status === 'new' || (c.joined_24h || 0) > 0,
  attributed: c => Boolean(c.attribution),
  dormant: c => c.status === 'dormant',
}


export default function Campaigns() {
  return (
    <div className="space-y-6 animate-fade-in">
      <CampaignList />
    </div>
  )
}


function CampaignList() {
  const { params } = useScope()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const [state, setState] = useState({ data: null, loading: true, error: null })
  const filter = searchParams.get('filter') || ''
  const sort = SORTS[searchParams.get('sort')] ? searchParams.get('sort') : 'recent'
  const show = STATUS_FILTERS[searchParams.get('show')] ? searchParams.get('show') : ''
  const [shown, setShown] = useState(PAGE)
  const [attempt, setAttempt] = useState(0)
  const retry = () => setAttempt(n => n + 1)

  useEffect(() => {
    let cancelled = false
    setState(s => ({ ...s, loading: true }))
    fetchCampaigns(params)
      .then(data => { if (!cancelled) setState({ data, loading: false, error: null }) })
      .catch(err => { if (!cancelled) setState(s => ({ ...s, loading: false, error: err.message })) })
    return () => { cancelled = true }
  }, [params, attempt])

  const setParam = (key, value) => {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev)
      if (value) next.set(key, value)
      else next.delete(key)
      return next
    }, { replace: true })
    setShown(PAGE)
  }

  const campaigns = useMemo(() => state.data?.campaigns || [], [state.data])
  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase().replace(/^#/, '')
    return campaigns
      .filter(STATUS_FILTERS[show])
      .filter(c => {
        if (!needle) return true
        const hay = [
          String(c.id), c.name, c.status, c.attribution?.name, ...(c.protocols || []), ...(c.sensors || []),
          ...(c.top_detections || []).flatMap(d => [d.id, d.name]), ...(c.rules || []),
          ...(c.countries || []).flatMap(k => [k.code, k.name]),
          ...(c.evidence || []).flatMap(e => [e.label, e.display, e.value]),
        ].filter(Boolean).join(' ').toLowerCase()
        return hay.includes(needle)
      })
      .sort(SORTS[sort])
  }, [campaigns, filter, sort, show])

  const meta = state.data?.meta || {}
  const linked = campaigns.reduce((sum, c) => sum + c.size, 0)
  const header = (
    <PageTabs
      title="Campaigns"
      meta={state.data ? `${formatNumber(linked)} IPs in ${formatNumber(campaigns.length)} campaign${campaigns.length === 1 ? '' : 's'}` : null}
    />
  )

  if (state.loading && !state.data) return <>{header}<div className="skeleton h-80 rounded-xl" /></>
  if (state.error && !state.data) {
    return (
      <>
        {header}
        <LoadError title="Unable to load campaigns" message={state.error} onRetry={retry} />
      </>
    )
  }

  return (
    <>
      {header}
      {state.error && <LoadError stale message={state.error} onRetry={retry} />}
      <div className="flex flex-wrap items-center gap-3">
        <input
          type="search"
          value={filter}
          onChange={e => setParam('filter', e.target.value)}
          aria-label="Filter campaigns"
          placeholder="Filter by name, #id, evidence, rule, country, protocol or sensor…"
          className="flex-1 min-w-[220px] bg-surface-secondary border border-border rounded-lg px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-border-light"
        />
        <select
          value={sort}
          onChange={e => setParam('sort', e.target.value === 'recent' ? '' : e.target.value)}
          className="px-2.5 py-1.5 bg-surface-secondary border border-border rounded-lg text-text-primary text-xs focus:border-border-light outline-none"
          aria-label="Sort"
        >
          <option value="recent">Sort: last seen</option>
          <option value="size">Sort: members</option>
          <option value="score">Sort: top score</option>
          <option value="growth">Sort: new members</option>
        </select>
        <select
          value={show}
          onChange={e => setParam('show', e.target.value)}
          className="px-2.5 py-1.5 bg-surface-secondary border border-border rounded-lg text-text-primary text-xs focus:border-border-light outline-none"
          aria-label="Show"
        >
          <option value="">All campaigns</option>
          <option value="live">New or active</option>
          <option value="new">With new members</option>
          <option value="attributed">Attributed</option>
          <option value="dormant">Dormant</option>
        </select>
        <span className="text-xs text-text-muted" title={meta.last_run_at ? `Last clustering ${formatTimestampUTC(meta.last_run_at)}` : undefined}>
          {meta.last_run_at ? `Clustered ${timeAgo(meta.last_run_at)}` : 'Not clustered yet'}
          {meta.lookback_days ? ` · ${meta.lookback_days}-day window` : ''}
        </span>
      </div>

      {meta.last_error && (
        <div className="glass-card p-3 text-xs text-verdict-suspicious border-verdict-suspicious/20">
          Last clustering run failed: {meta.last_error}
        </div>
      )}

      <div className={`glass-card overflow-hidden transition-opacity ${state.loading ? 'opacity-60' : ''}`} aria-busy={state.loading}>
        {campaigns.length === 0 ? (
          <div className="px-6 py-12 text-center space-y-2 max-w-xl mx-auto">
            <div className="text-sm text-text-secondary">No campaign in this scope yet.</div>
            <p className="text-xs text-text-muted leading-relaxed">
              Attackers are grouped when they share a payload host, run the same shell script, reuse a credential
              dictionary or the same tooling. Clustering runs every few minutes over recent activity.
            </p>
          </div>
        ) : rows.length === 0 ? (
          <div className="px-6 py-12 text-center text-text-muted text-sm">No campaign matches the filters.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-sm">
              <thead>
                <tr className="border-b border-border bg-surface-tertiary/50 text-[11px] text-text-muted">
                  <th className="px-3 py-2.5 text-left">Campaign</th>
                  <th className="px-3 py-2.5 text-left">Members</th>
                  <th className="px-3 py-2.5 text-left">Stage</th>
                  <th className="px-3 py-2.5 text-left">Origin</th>
                  <th className="px-3 py-2.5 text-left">Protocols</th>
                  <th className="px-3 py-2.5 text-right">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, shown).map(c => (
                  <tr
                    key={c.id}
                    {...rowLink(() => navigate(`/campaigns/${c.id}`))}
                    className="row-link border-b border-border/40 hover:bg-surface-hover/30 transition-colors align-top"
                  >
                    <td className="px-3 py-3 max-w-[460px]">
                      <div className="flex items-baseline gap-2 min-w-0">
                        <span className="text-[11px] font-mono text-text-muted shrink-0">#{c.id}</span>
                        <CampaignTitle campaign={c} className="text-[13px]" focusClass="font-mono text-[12px] text-text-secondary" />
                      </div>
                      {c.evidence?.length > 0 && (
                        <div className="text-[11px] text-text-muted truncate mt-1" title={c.evidence.map(e => `${e.label}: ${e.display || e.value}`).join('\n')}>
                          {c.evidence.map(e => e.label).filter((v, i, a) => a.indexOf(v) === i).join(' · ')}
                        </div>
                      )}
                      <CampaignBadges campaign={c} />
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex items-center gap-2.5">
                        <span className="text-xs font-mono text-text-primary tabular-nums w-10">{formatNumber(c.size)}</span>
                        <VerdictBar verdicts={c.verdicts} total={c.size} className="w-20" />
                      </div>
                      <div className="text-[11px] text-text-muted mt-1">top score {c.max_score || 0}</div>
                    </td>
                    <td className="px-3 py-3"><StageTag stage={c.stage} /></td>
                    <td className="px-3 py-3 text-xs text-text-secondary whitespace-nowrap">
                      {c.countries?.length > 0 ? (
                        <span title={c.countries.map(k => `${k.name}: ${k.count}`).join('\n')}>
                          {c.countries.slice(0, 4).map(k => countryFlag(k.code) || k.code).join(' ')}
                          {(c.country_count || c.countries.length) > 4 && (
                            <span className="text-text-muted"> +{(c.country_count || c.countries.length) - 4}</span>
                          )}
                        </span>
                      ) : <span className="text-text-muted">—</span>}
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1">
                        {(c.protocols || []).slice(0, 4).map(p => <ProtocolTag key={p} protocol={p} />)}
                      </div>
                    </td>
                    <td className="px-3 py-3 text-right text-xs text-text-muted whitespace-nowrap" title={formatTimestampUTC(c.last_seen)}>
                      {timeAgo(c.last_seen)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {rows.length > shown && (
          <button
            onClick={() => setShown(n => n + PAGE * 2)}
            className="w-full py-2.5 text-xs font-semibold text-accent hover:bg-surface-hover/30 border-t border-border/50"
          >
            Show more ({formatNumber(rows.length - shown)} remaining)
          </button>
        )}
      </div>
    </>
  )
}


function CampaignBadges({ campaign: c }) {
  const growing = (c.joined_24h || 0) > 0
  const showStatus = c.status === 'new' || c.status === 'dormant'
  if (!c.attribution && !showStatus && !growing && c.confidence !== 'low') return null
  return (
    <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
      <AttributionTag attribution={c.attribution} />
      {showStatus && <StatusTag status={c.status} />}
      {growing && (
        <span className="text-[11px] font-medium text-accent whitespace-nowrap" title="Members that joined in the last 24 hours">
          +{formatNumber(c.joined_24h)} new
        </span>
      )}
      {c.confidence === 'low' && <ConfidenceTag level="low" />}
    </div>
  )
}
