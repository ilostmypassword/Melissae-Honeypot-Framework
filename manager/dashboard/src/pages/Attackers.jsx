import { useState, useEffect, useMemo } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { fetchInsights, fetchLogStats, fetchNotes, fetchThreats } from '../api'
import PageTabs from '../components/PageTabs'
import StatCard from '../components/StatCard'
import IpLink from '../components/IpLink'
import ErrorBoundary from '../components/ErrorBoundary'
import LoadError from '../components/LoadError'
import Password, { LoginPair, isSearchable, loginItem, loginTerm } from '../components/Password'
import RankedList from '../components/RankedList'
import WorldMap from '../components/WorldMap'
import { ProtocolTag, TrustedTag, VerdictTag } from '../components/Tags'
import { useScope } from '../context/ScopeContext'
import { buildStixBundle, downloadJson } from '../stix'
import {
  countryFlag, formatNumber, formatTimestampUTC, mqlTerm, networkLabel, rowLink, timeAgo, timestampToMs, PROTOCOL_COLORS,
} from '../utils'

const TABS = [
  { to: '/attackers', label: 'List' },
  { to: '/attackers/map', label: 'Map' },
  { to: '/attackers/insights', label: 'Insights' },
]
const VERDICTS = ['malicious', 'suspicious', 'benign']
const VERDICT_DOTS = { malicious: 'bg-verdict-malicious', suspicious: 'bg-verdict-suspicious', benign: 'bg-verdict-benign' }
const PAGE = 50
const MAX_THREATS = 2000
const SORTS = {
  score: (a, b) => (b['protocol-score'] || 0) - (a['protocol-score'] || 0) || String(a.ip).localeCompare(String(b.ip)),
  last_seen: (a, b) => (timestampToMs(b.last_seen) || 0) - (timestampToMs(a.last_seen) || 0),
  alerts: (a, b) => (b.alert_count || 0) - (a.alert_count || 0),
}


function useThreats() {
  const { params } = useScope()
  const [state, setState] = useState({ threats: [], notes: {}, loading: true, error: null })
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let cancelled = false
    setState(s => ({ ...s, loading: true }))
    Promise.all([fetchThreats(params), fetchNotes().catch(() => ({}))])
      .then(([threats, notes]) => {
        if (!cancelled) setState({ threats: Array.isArray(threats) ? threats : [], notes: notes || {}, loading: false, error: null })
      })
      .catch(err => { if (!cancelled) setState(s => ({ ...s, loading: false, error: err.message })) })
    return () => { cancelled = true }
  }, [params, attempt])
  return { ...state, retry: () => setAttempt(n => n + 1) }
}

function CapNotice({ count }) {
  if (count < MAX_THREATS) return null
  return (
    <p className="text-[11px] text-text-muted">
      Only the {formatNumber(MAX_THREATS)} highest scores are loaded: counts, filters and exports cover those. Narrow the period or the sensor to see the others.
    </p>
  )
}


export default function Attackers({ view = 'list' }) {
  return (
    <div className="space-y-6 animate-fade-in">
      <PageTabs title="Attackers" tabs={TABS} />
      {view === 'map' ? <MapView /> : view === 'insights' ? <InsightsView /> : <ListView />}
    </div>
  )
}


function ListView() {
  const { threats, notes, loading, error, retry } = useThreats()
  const [searchParams, setSearchParams] = useSearchParams()
  const navigate = useNavigate()
  const verdict = VERDICTS.includes(searchParams.get('verdict')) ? searchParams.get('verdict') : ''
  const filter = searchParams.get('filter') || ''
  const sort = SORTS[searchParams.get('sort')] ? searchParams.get('sort') : 'score'
  const [shown, setShown] = useState(PAGE)

  const setParam = (key, value) => {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev)
      if (value) next.set(key, value)
      else next.delete(key)
      return next
    }, { replace: true })
    setShown(PAGE)
  }

  const clearFilters = () => {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev)
      next.delete('filter')
      next.delete('verdict')
      return next
    }, { replace: true })
  }

  const counts = useMemo(() => {
    const c = { total: threats.length, malicious: 0, suspicious: 0, benign: 0 }
    for (const t of threats) {
      const v = String(t.verdict || '').toLowerCase()
      if (v in c) c[v]++
    }
    return c
  }, [threats])

  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    const asn = Number(needle.match(/^as ?(\d{1,10})$/)?.[1])
    const knownNetwork = threats.some(t => t.geo?.asn === asn)
    return threats
      .filter(t => !verdict || String(t.verdict || '').toLowerCase() === verdict)
      .filter(t => {
        if (!needle) return true
        if (knownNetwork) return t.geo?.asn === asn
        const hay = [
          t.ip, t.geo?.country, t.geo?.city, t.geo?.org, t.geo?.isp, networkLabel(t.geo),
          ...(t.tags || []), ...(t.rules || []).map(r => `${r.id} ${r.name}`), notes[t.ip]?.text,
          t.campaign && `#${t.campaign.id} campaign ${t.campaign.name}`,
        ].filter(Boolean).join(' ').toLowerCase()
        return hay.includes(needle)
      })
      .sort(SORTS[sort])
  }, [threats, notes, verdict, filter, sort])

  const exportStix = async () => {
    if (rows.length === 0) return
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, -5)
    downloadJson(await buildStixBundle(rows), `melissae-iocs_stix_${stamp}.json`)
  }

  if (loading && threats.length === 0) return <Skeleton />
  if (error && threats.length === 0) return <LoadError message={error} onRetry={retry} />

  return (
    <>
      {error && <LoadError stale message={error} onRetry={retry} />}
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex max-w-full overflow-x-auto scrollbar-none bg-surface-secondary rounded-lg border border-border p-0.5">
          {['', ...VERDICTS].map(v => (
            <button
              key={v || 'all'}
              onClick={() => setParam('verdict', v)}
              aria-pressed={verdict === v}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium capitalize transition-colors ${
                verdict === v ? 'bg-surface-hover text-text-primary' : 'text-text-muted hover:text-text-secondary'
              }`}
            >
              {v && <span className={`w-1.5 h-1.5 rounded-full ${VERDICT_DOTS[v]}`} />}
              {v || 'All'}
              <span className="tabular-nums text-text-muted">{formatNumber(v ? counts[v] : counts.total)}</span>
            </button>
          ))}
        </div>
        <input
          type="search"
          value={filter}
          onChange={e => setParam('filter', e.target.value)}
          aria-label="Filter attackers"
          placeholder="Filter by IP, country, ISP, AS number or name, rule, tag, campaign or note…"
          className="flex-1 min-w-[220px] bg-surface-secondary border border-border rounded-lg px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-border-light"
        />
        <select
          value={sort}
          onChange={e => setParam('sort', e.target.value === 'score' ? '' : e.target.value)}
          className="px-2.5 py-1.5 bg-surface-secondary border border-border rounded-lg text-text-primary text-xs focus:border-border-light outline-none"
          aria-label="Sort"
        >
          <option value="score">Sort: score</option>
          <option value="last_seen">Sort: last seen</option>
          <option value="alerts">Sort: alerts</option>
        </select>
        <button
          onClick={exportStix}
          disabled={rows.length === 0}
          className="btn"
          title="Export the attackers listed below as a STIX 2.1 bundle"
        >
          Export STIX <span className="text-text-muted tabular-nums">{rows.length}</span>
        </button>
      </div>

      <CapNotice count={threats.length} />

      <div className={`glass-card overflow-hidden transition-opacity ${loading ? 'opacity-60' : ''}`} aria-busy={loading}>
        {rows.length === 0 ? (
          <div className="px-6 py-12 text-center text-text-muted text-sm">
            {threats.length === 0
              ? 'No attacker in this scope. Widen the period or pick another sensor above.'
              : <>No attacker matches. <button onClick={clearFilters} className="text-accent hover:underline">Clear filters</button></>}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-sm">
              <thead>
                <tr className="border-b border-border bg-surface-tertiary/50 text-[11px] text-text-muted">
                  <th className="px-3 py-2.5 text-left">IP</th>
                  <th className="px-3 py-2.5 text-left">Threat</th>
                  <th className="px-3 py-2.5 text-left">Origin</th>
                  <th className="px-3 py-2.5 text-left">Protocols</th>
                  <th className="px-3 py-2.5 text-left">Top detections</th>
                  <th className="px-3 py-2.5 text-right">Alerts</th>
                  <th className="px-3 py-2.5 text-right">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, shown).map(t => {
                  const score = t['protocol-score'] || 0
                  const flag = countryFlag(t.geo?.country_code)
                  const topRules = [...(t.rules || [])].sort((a, b) => (b.score || 0) - (a.score || 0)).slice(0, 2)
                  return (
                    <tr
                      key={t.ip}
                      {...rowLink(() => navigate(`/attackers/${encodeURIComponent(t.ip)}`))}
                      className="row-link border-b border-border/40 hover:bg-surface-hover/30 transition-colors"
                    >
                      <td className="px-3 py-2.5"><IpLink ip={t.ip} note={notes[t.ip]?.text} /></td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-2.5">
                          <VerdictTag verdict={t.verdict} />
                          <span className="text-xs font-mono text-text-secondary tabular-nums">{score}</span>
                          {t.campaign && (
                            <Link
                              to={`/campaigns/${t.campaign.id}`}
                              onClick={e => e.stopPropagation()}
                              className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-accent/10 text-accent-hover hover:bg-accent/20 whitespace-nowrap"
                              title={`Campaign #${t.campaign.id}: ${t.campaign.name} (${t.campaign.size} IPs)${t.campaign.boost ? ` · +${t.campaign.boost} score boost` : ''}`}
                            >
                              #{t.campaign.id}
                            </Link>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 text-xs text-text-secondary whitespace-nowrap max-w-[180px] truncate" title={[t.geo?.org || t.geo?.isp, networkLabel(t.geo)].filter(Boolean).join(' · ')}>
                        {flag && <span className="mr-1.5">{flag}</span>}
                        {t.geo?.country || <span className="text-text-muted">private / unknown</span>}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {(t.protocols || []).slice(0, 4).map(p => <ProtocolTag key={p} protocol={p} />)}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 text-[11px] text-text-secondary max-w-[260px]">
                        <div className="truncate">{topRules.map(r => r.name || r.id).join(' · ') || '—'}</div>
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono text-xs text-text-secondary">{t.alert_count || 0}</td>
                      <td className="px-3 py-2.5 text-right text-xs text-text-muted whitespace-nowrap" title={formatTimestampUTC(t.last_seen)}>{timeAgo(t.last_seen)}</td>
                    </tr>
                  )
                })}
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


function MapView() {
  const { threats, notes, loading, error, retry } = useThreats()
  const navigate = useNavigate()
  const filterBy = text => navigate(`/attackers?filter=${encodeURIComponent(text)}`)
  const openLocation = m => {
    if (m.ips.length === 1) navigate(`/attackers/${encodeURIComponent(m.ips[0].ip)}`)
    else filterBy(m.city || m.country || m.ips[0].ip)
  }

  const geo = useMemo(() => threats.filter(t => t.geo?.lat != null && t.geo?.lon != null), [threats])
  const local = useMemo(
    () => threats.filter(t => t.geo?.lat == null || t.geo?.lon == null).sort(SORTS.score),
    [threats],
  )
  const countries = useMemo(() => {
    const map = {}
    for (const t of geo) {
      const key = t.geo.country || 'Unknown'
      const row = map[key] || (map[key] = { country: key, code: t.geo.country_code, count: 0, malicious: 0, suspicious: 0, benign: 0 })
      row.count++
      const v = String(t.verdict || '').toLowerCase()
      if (v in row) row[v]++
    }
    return Object.values(map).sort((a, b) => b.count - a.count).slice(0, 15)
  }, [geo])

  if (loading && threats.length === 0) return <Skeleton />
  if (error && threats.length === 0) return <LoadError message={error} onRetry={retry} />

  return (
    <>
      {error && <LoadError stale message={error} onRetry={retry} />}
      <CapNotice count={threats.length} />
      <div className="glass-card p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="section-title">Attack origins</h3>
          <span className="text-xs text-text-muted">
            {formatNumber(geo.length)} geolocated · {formatNumber(local.length)} private or unknown
          </span>
        </div>
        <div className="h-[500px]">
          {geo.length > 0 ? (
            <ErrorBoundary title="The map could not be displayed">
              <WorldMap threats={threats} onOpen={openLocation} />
            </ErrorBoundary>
          ) : (
            <div className="h-full flex items-center justify-center text-sm text-text-muted">No geolocated attacker in scope</div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="glass-card p-5">
          <h3 className="section-title mb-4">Top countries</h3>
          <div className="panel-scroll h-[320px] -mr-3 pr-1">
            {countries.length === 0 ? (
              <div className="text-sm text-text-muted italic text-center py-4">No data</div>
            ) : (
              <table className="w-full text-sm">
                <thead className="sticky top-0 bg-surface-secondary">
                  <tr className="text-text-muted text-[11px] border-b border-border">
                    <th className="text-left py-2 px-2">Country</th>
                    <th className="text-right py-2 px-2">IPs</th>
                    <th className="text-right py-2 px-2">Mal.</th>
                    <th className="text-right py-2 px-2">Susp.</th>
                  </tr>
                </thead>
                <tbody>
                  {countries.map(c => (
                    <tr
                      key={c.country}
                      {...rowLink(() => filterBy(c.country))}
                      className="row-link border-b border-border/40 hover:bg-surface-hover/30"
                    >
                      <td className="py-2 px-2 text-text-primary">
                        {countryFlag(c.code) && <span className="mr-1.5">{countryFlag(c.code)}</span>}{c.country}
                      </td>
                      <td className="py-2 px-2 text-right font-mono text-text-secondary">{c.count}</td>
                      <td className="py-2 px-2 text-right font-mono text-verdict-malicious">{c.malicious || '–'}</td>
                      <td className="py-2 px-2 text-right font-mono text-verdict-suspicious">{c.suspicious || '–'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
        <div className="glass-card p-5">
          <h3 className="section-title mb-1">Private network sources</h3>
          <p className="text-[11px] text-text-muted mb-3">Internal or unresolvable addresses cannot be placed on the map.</p>
          <div className="panel-scroll h-[320px] -mr-3 pr-1 divide-y divide-border/40">
            {local.length === 0 ? (
              <div className="text-sm text-text-muted italic text-center py-4">None</div>
            ) : (
              local.slice(0, 200).map(t => (
                <div key={t.ip} className="flex items-center gap-3 py-2">
                  <span className="flex-1 min-w-0"><IpLink ip={t.ip} note={notes[t.ip]?.text} /></span>
                  <VerdictTag verdict={t.verdict} />
                  <span className="text-xs font-mono text-text-secondary w-10 text-right">{t['protocol-score'] ?? '—'}</span>
                </div>
              ))
            )}
            {local.length > 200 && <div className="py-2 text-[11px] text-text-muted">+{formatNumber(local.length - 200)} more in the list</div>}
          </div>
        </div>
      </div>
    </>
  )
}


function InsightsView() {
  const { params } = useScope()
  const navigate = useNavigate()
  const [data, setData] = useState(null)
  const [stats, setStats] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    Promise.all([fetchInsights(params), fetchLogStats(params).catch(() => null)])
      .then(([insights, logStats]) => {
        if (cancelled) return
        setData(insights)
        setStats(logStats)
        setError(null)
      })
      .catch(err => { if (!cancelled) setError(err.message) })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [params, attempt])

  const goSearch = q => navigate(`/search?q=${encodeURIComponent(q)}`)

  const retry = () => setAttempt(n => n + 1)
  if (error && !data) return <LoadError message={error} onRetry={retry} />
  if (!data) return <Skeleton />

  const outcomes = [
    { label: 'SSH logins', value: stats?.successSSH, q: 'protocol:ssh AND action:successful AND NOT kind:command' },
    { label: 'FTP logins', value: stats?.successFTP, q: 'protocol:ftp AND action:successful' },
    { label: 'Telnet logins', value: stats?.successTelnet, q: 'protocol:telnet AND action:successful AND NOT kind:command' },
    { label: 'Modbus writes', value: stats?.modbusWrites, q: 'protocol:modbus AND action:write' },
  ]

  return (
    <div aria-busy={loading} className={`space-y-6 transition-opacity ${loading ? 'opacity-60' : ''}`}>
      {error && <LoadError stale message={error} onRetry={retry} />}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {outcomes.map(o => (
          <StatCard
            key={o.label}
            value={o.value || 0}
            label={o.label}
            variant={o.value ? 'warning' : 'default'}
            onClick={o.value ? () => goSearch(o.q) : undefined}
          />
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel title="Most active addresses">
          <RankedList
            items={data.top_ips}
            accent="#c07d7d"
            onSelect={r => navigate(`/attackers/${encodeURIComponent(r.value)}`)}
            renderLabel={r => (
              <span className="flex items-center gap-2 min-w-0">
                <span className="w-5 shrink-0 text-center">{countryFlag(r.country_code) || '·'}</span>
                <span className="text-accent truncate">{r.value}</span>
                {r.verdict && <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${VERDICT_DOTS[r.verdict] || VERDICT_DOTS.benign}`} title={r.verdict} />}
                {r.trusted && <TrustedTag />}
              </span>
            )}
          />
        </Panel>
        <Panel title="Countries (attackers)">
          <RankedList
            items={(data.countries || []).map(c => ({ ...c, value: c.country }))}
            accent="#7f8ea3"
            onSelect={r => navigate(`/attackers?filter=${encodeURIComponent(r.value)}`)}
            renderLabel={r => (
              <span><span className="mr-2">{countryFlag(r.country_code) || '·'}</span>{r.value}</span>
            )}
          />
        </Panel>
      </div>

      {data.top_passwords?.length > 0 ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <Panel title="Usernames tried (SSH, FTP, Telnet)">
            <RankedList items={data.top_users} accent="#c4a36a" onSelect={r => goSearch(mqlTerm('user', r.value))} />
          </Panel>
          <Panel title="Passwords tried">
            <RankedList
              items={data.top_passwords.map(r => ({ ...r, searchable: isSearchable(r.value) }))}
              accent="#c4a36a"
              onSelect={r => goSearch(mqlTerm('password', r.value))}
              renderLabel={r => <Password value={r.value} />}
            />
          </Panel>
          <Panel title="Username and password pairs">
            <RankedList
              items={data.top_logins.map(loginItem)}
              accent="#c4a36a"
              onSelect={r => goSearch(loginTerm(r))}
              renderLabel={r => <LoginPair user={r.user} password={r.password} />}
            />
          </Panel>
        </div>
      ) : (
        <Panel title="Usernames tried (SSH, FTP, Telnet)">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6">
            <RankedList items={(data.top_users || []).slice(0, 10)} accent="#c4a36a" onSelect={r => goSearch(mqlTerm('user', r.value))} />
            <RankedList items={(data.top_users || []).slice(10, 20)} scaleMax={data.top_users?.[0]?.count} accent="#c4a36a" onSelect={r => goSearch(mqlTerm('user', r.value))} empty="" />
          </div>
        </Panel>
      )}

      {(data.http_paths?.length > 0 || data.http_user_agents?.length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <Panel title="HTTP paths">
            <RankedList items={data.http_paths} accent={PROTOCOL_COLORS.http} onSelect={r => goSearch(`protocol:http AND ${mqlTerm('path', r.value)}`)} />
          </Panel>
          <Panel title="HTTP user agents">
            <RankedList items={data.http_user_agents} accent={PROTOCOL_COLORS.http} onSelect={r => goSearch(`protocol:http AND ${mqlTerm('user-agent', r.value)}`)} />
          </Panel>
          <Panel title="HTTP methods">
            <RankedList items={data.http_methods} accent={PROTOCOL_COLORS.http} onSelect={r => goSearch(`protocol:http AND ${mqlTerm('action', r.value)}`)} />
          </Panel>
        </div>
      )}
    </div>
  )
}


function Panel({ title, children }) {
  return (
    <div className="glass-card p-5">
      <h3 className="section-title mb-3">{title}</h3>
      <div className="panel-scroll h-[320px] -mr-3 pr-1">{children}</div>
    </div>
  )
}

function Skeleton() {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {Array.from({ length: 4 }, (_, i) => <div key={i} className="skeleton h-24 rounded-xl" />)}
      </div>
      <div className="skeleton h-80 rounded-xl" />
    </div>
  )
}
