import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, Navigate, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { fetchCampaign, fetchInspektorStatus, fetchThreats } from '../api'
import { useInspektor } from '../context/InspektorContext'
import IpLink from '../components/IpLink'
import LoadError from '../components/LoadError'
import { useDocumentTitle, useRemote } from '../hooks'
import { passwordText } from '../components/Password'
import RankedList from '../components/RankedList'
import { ProtocolTag, SeverityTag, VerdictTag } from '../components/Tags'
import { Empty, FilesPanel, IocPanel, Section } from '../components/Panels'
import { AttributionTag, CampaignTitle, ConfidenceTag, PACE, STAGES, StageTag, StatusTag, StrengthTag, VerdictBar, confidenceHint } from '../components/CampaignBits'
import { ProtocolTimelineChart } from '../components/charts'
import { buildCampaignStixBundle, downloadJson } from '../stix'
import {
  copyText, countryFlag, formatDuration, formatNumber, formatTimestampUTC, mitreUrl, mqlTerm, networkLabel, timeAgo, timestampToMs,
  PROTOCOL_COLORS,
} from '../utils'

const MEMBER_PAGE = 50
const REFRESH_INTERVAL = 60_000
const MAX_MQL = 1900

function plural(n, word) {
  return `${formatNumber(n)} ${word}${n === 1 ? '' : 's'}`
}

function isRecent(ts) {
  const ms = timestampToMs(ts)
  return Boolean(ms) && Date.now() - ms < 86400000
}

function formatSeconds(s) {
  if (s == null) return '—'
  if (s < 1) return `${Math.round(s * 1000)} ms`
  if (s < 90) return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`
  return formatDuration(s * 1000)
}

const LINEAGE = {
  created: (ids) => (ids.length ? 'Formed from members of' : 'First linked'),
  merged: () => 'Absorbed',
  gained: () => 'Took members from',
  split: () => 'Members moved to',
}


function Detections({ data }) {
  const rules = data.detections || []
  const techniques = data.techniques || []
  return (
    <Section title="What the members triggered" subtitle="Detection rules matched by members, most severe first, and their MITRE ATT&CK techniques">
      {rules.length > 0 && (
        <div className="divide-y divide-border/40 -mt-1">
          {rules.map(r => (
            <Link key={r.id} to={`/alerts?status=&rule_id=${encodeURIComponent(r.id)}`} className="flex items-center gap-3 py-2 hover:bg-surface-hover/30 -mx-2 px-2 rounded-md">
              <span className="w-20 shrink-0"><SeverityTag severity={r.severity} /></span>
              <span className="text-[11px] font-mono text-text-muted w-14 shrink-0">{r.id}</span>
              <span className="text-xs text-text-primary flex-1 min-w-0 truncate" title={r.name}>{r.name}</span>
              <span className="text-xs font-mono text-text-secondary shrink-0">{formatNumber(r.members)}/{formatNumber(data.size)}</span>
            </Link>
          ))}
        </div>
      )}
      {techniques.length > 0 && (
        <div className={rules.length > 0 ? 'mt-4 pt-4 border-t border-border/50' : ''}>
          <div className="text-[11px] text-text-muted mb-2">MITRE ATT&CK</div>
          <div className="flex flex-wrap gap-1.5 [overflow-wrap:anywhere]">
            {techniques.map(t => (
              <a
                key={t.value}
                href={mitreUrl(t.value)}
                target="_blank"
                rel="noopener noreferrer"
                className="px-2 py-0.5 rounded-md bg-surface-tertiary text-[11px] font-mono text-text-secondary hover:text-text-primary"
                title={`${plural(t.members, 'member')}`}
              >
                {t.value} <span className="text-text-muted">{formatNumber(t.members)}</span>
              </a>
            ))}
          </div>
        </div>
      )}
    </Section>
  )
}


function SizeSparkline({ history }) {
  const points = (history || []).filter(h => typeof h?.size === 'number')
  if (points.length < 2) return null
  const max = Math.max(...points.map(p => p.size), 1)
  const w = 240
  const h = 44
  const step = w / (points.length - 1)
  const path = points.map((p, i) => `${i ? 'L' : 'M'}${(i * step).toFixed(1)},${(h - 4 - ((p.size / max) * (h - 8))).toFixed(1)}`).join(' ')
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-11" role="img" aria-label="Members over time">
      <path d={path} fill="none" stroke="currentColor" strokeWidth="1.5" className="text-accent" />
    </svg>
  )
}

function Evolution({ data }) {
  const history = data.history || []
  const lineage = [...(data.lineage || [])].reverse()
  const first = history[0]?.size
  const growing = (data.joined_24h || 0) > 0
  if (history.length < 2 && lineage.length <= 1 && !growing) return null
  return (
    <Section
      title="Evolution"
      subtitle={first != null && first !== data.size ? `From ${plural(first, 'member')} to ${formatNumber(data.size)}` : 'Membership changes between clustering runs'}
    >
      <SizeSparkline history={history} />
      {growing && (
        <div className="text-xs text-accent mt-2">+{plural(data.joined_24h, 'member')} in the last 24 hours</div>
      )}
      {lineage.length > 0 && (
        <ol className="mt-3 space-y-1.5">
          {lineage.slice(0, 8).map((e, i) => {
            const ids = e.ids || []
            const label = (LINEAGE[e.type] || (() => e.type))(ids)
            return (
              <li key={`${e.at}-${e.type}-${i}`} className="flex items-baseline gap-2 text-xs">
                <span className="text-[11px] text-text-muted w-16 shrink-0" title={formatTimestampUTC(e.at)}>{timeAgo(e.at)}</span>
                <span className="text-text-secondary">
                  {label}
                  {ids.map(x => (
                    <Link key={x} to={`/campaigns/${x}`} className="ml-1 font-mono text-accent hover:underline">#{x}</Link>
                  ))}
                </span>
              </li>
            )
          })}
        </ol>
      )}
    </Section>
  )
}


export default function Campaign() {
  const { id } = useParams()
  const [searchParams] = useSearchParams()
  const mergedFrom = /^\d+$/.test(searchParams.get('merged') || '') ? searchParams.get('merged') : null
  const { data, error, fresh, retry } = useRemote(useCallback(() => fetchCampaign(id), [id]), REFRESH_INTERVAL)
  useDocumentTitle(`Campaign #${id}`)

  if (!fresh) return <CampaignSkeleton />
  if (error?.data?.merged_into) {
    return <Navigate to={`/campaigns/${error.data.merged_into}?merged=${encodeURIComponent(id)}`} replace />
  }
  if (error && (!data || error.status === 404)) {
    return (
      <div className="space-y-4 animate-fade-in">
        <BackLink />
        {error.status === 404 ? (
          <div className="glass-card p-8 text-center">
            <div className="font-mono text-text-primary">Campaign #{id}</div>
            <div className="text-sm text-text-muted mt-2">
              This campaign no longer exists: its members stopped sharing evidence or left the clustering window.
            </div>
          </div>
        ) : <LoadError title={`Unable to load campaign #${id}`} message={error.message} onRetry={retry} />}
      </div>
    )
  }
  const iocs = data.iocs || { urls: [], domains: [], ips: [] }
  const toCount = list => (list || []).map(i => ({ value: i.value, count: i.members }))
  const network = { urls: toCount(iocs.urls), domains: toCount(iocs.domains), ips: toCount(iocs.ips) }
  const hasIocs = network.urls.length + network.domains.length + network.ips.length > 0
  const http = [['User-agents', data.user_agents], ['Paths', data.paths]].filter(([, l]) => l?.length > 0)

  return (
    <div className="space-y-5 animate-fade-in">
      <BackLink />
      {mergedFrom && String(mergedFrom) !== String(data.id) && (
        <div className="glass-card px-4 py-2.5 text-xs text-text-secondary">
          Campaign #{mergedFrom} no longer exists: its members were merged into this campaign.
        </div>
      )}
      <Header data={data} />
      {error && <LoadError stale message={error.message} onRetry={retry} />}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5 items-start">
        <div className="xl:col-span-2 space-y-5 min-w-0">
          <Evidence evidence={data.evidence || []} size={data.size} cohesion={data.cohesion} />
          <Section title="Activity" subtitle="Events per day from every member, by protocol">
            <div className="h-56">
              <ProtocolTimelineChart logs={(data.timeline || []).map(r => ({ date: r.day, protocol: r.protocol, count: r.count }))} />
            </div>
          </Section>
          {(data.detections?.length > 0 || data.techniques?.length > 0) && <Detections data={data} />}
          {data.commands?.length > 0 && <Commands commands={data.commands} size={data.size} />}
          <Members data={data} />
        </div>
        <div className="space-y-5 min-w-0">
          <Composition data={data} />
          <Evolution data={data} />
          {hasIocs && (
            <IocPanel
              iocs={network}
              subtitle="Extracted from member commands, defanged when copied"
              renderCount={i => plural(i.count, 'IP')}
            />
          )}
          {iocs.files?.length > 0 && (
            <FilesPanel
              files={iocs.files.map(f => ({ ...f, sha256: f.value, names: [f.name] }))}
              note={f => `Dropped by ${plural(f.members, 'member')}`}
            />
          )}
          {data.users?.length > 0 && (
            <Section title="Usernames tried" subtitle="Number of members that tried each account">
              <div className="panel-scroll max-h-[300px] -mr-3 pr-1">
                <RankedList items={data.users.map(u => ({ value: u.value, count: u.members }))} accent="#c4a36a" />
              </div>
            </Section>
          )}
          {http.length > 0 && (
            <Section title="HTTP fingerprint" subtitle="Number of members sending each value">
              <div className="space-y-4">
                {http.map(([label, list]) => (
                  <div key={label}>
                    <div className="text-[11px] text-text-muted mb-1">{label}</div>
                    <RankedList items={list.map(i => ({ value: i.value, count: i.members }))} accent={PROTOCOL_COLORS.http} limit={8} />
                  </div>
                ))}
              </div>
            </Section>
          )}
        </div>
      </div>
    </div>
  )
}


function BackLink() {
  return (
    <Link to="/campaigns" className="inline-flex items-center gap-1 text-xs text-text-muted hover:text-text-primary transition-colors">
      ← Campaigns
    </Link>
  )
}


function Header({ data }) {
  const navigate = useNavigate()
  const { send, busy: inspektorBusy } = useInspektor()
  const [inspektorReady, setInspektorReady] = useState(false)
  const [copied, setCopied] = useState(false)
  const [exportState, setExportState] = useState('')
  const members = data.members || []
  const duration = (timestampToMs(data.last_seen) || 0) - (timestampToMs(data.first_seen) || 0)
  const mql = members.map(m => mqlTerm('ip', m.ip)).join(' OR ')
  const canSearch = members.length > 0 && !data.members_truncated && mql.length <= MAX_MQL

  useEffect(() => {
    let cancelled = false
    fetchInspektorStatus().then(s => { if (!cancelled) setInspektorReady(Boolean(s?.enabled && s?.configured && s?.ready)) })
    return () => { cancelled = true }
  }, [])

  const copyIps = async () => {
    if (await copyText(members.map(m => m.ip).join('\n'))) {
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    }
  }

  const askInspektor = () => {
    send(`Investigate campaign #${data.id}: explain what links its members, what they tried to achieve, how far they got on the honeypots and what I should do about it.`)
    navigate('/inspektor')
  }

  const exportStix = async () => {
    setExportState('busy')
    try {
      const threats = await fetchThreats({ campaign: data.id })
      downloadJson(await buildCampaignStixBundle(data, threats), `melissae-campaign-${data.id}_stix.json`)
      setExportState('')
    } catch {
      setExportState('failed')
    }
  }

  return (
    <div className="glass-card p-5 flex flex-col md:flex-row md:items-center gap-5">
      <div className="flex items-center gap-5 min-w-0 flex-1">
        <div className="shrink-0 w-20 text-center">
          <div className="text-4xl font-semibold font-mono leading-none text-text-primary">{formatNumber(data.size)}</div>
          <div className="text-[11px] text-text-muted mt-1.5">linked IPs</div>
        </div>
        <div className="min-w-0 space-y-1.5">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className="text-sm font-mono text-text-muted">#{data.id}</span>
            <CampaignTitle
              campaign={data}
              as="h1"
              className="text-lg"
              kindClass="font-semibold text-text-primary"
              focusClass="font-mono text-[15px] font-medium text-text-secondary"
            />
            <StageTag stage={data.stage} />
            <StatusTag status={data.status} />
            <AttributionTag attribution={data.attribution} />
          </div>
          <div className="flex items-center gap-x-3 gap-y-1 flex-wrap text-[11px] text-text-muted">
            <span title={formatTimestampUTC(data.first_seen)}>First seen {timeAgo(data.first_seen)}</span>
            <span title={formatTimestampUTC(data.last_seen)}>Last seen {timeAgo(data.last_seen)}</span>
            {duration > 0 && <span>active over {duration >= 172800000 ? `${Math.round(duration / 86400000)} days` : formatDuration(duration)}</span>}
            <span>{plural(data.events || 0, 'event')}</span>
            {data.sensors?.length > 0 && <span title={data.sensors.join(', ')}>{plural(data.sensors.length, 'sensor')}</span>}
            <span className="flex gap-1">{(data.protocols || []).map(p => <ProtocolTag key={p} protocol={p} />)}</span>
          </div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 md:justify-end">
        {inspektorReady && <button onClick={askInspektor} disabled={inspektorBusy} className="btn-primary">Ask Inspektor</button>}
        {canSearch && (
          <button onClick={() => navigate(`/search?q=${encodeURIComponent(mql)}&range=all`)} className="btn">All logs</button>
        )}
        <button onClick={copyIps} className="btn">{copied ? '✓ Copied' : 'Copy IPs'}</button>
        <button onClick={exportStix} disabled={exportState === 'busy'} className="btn">
          {{ busy: 'Exporting…', failed: 'Export failed, retry' }[exportState] || 'Export STIX'}
        </button>
      </div>
    </div>
  )
}


function evidenceValue(e) {
  const text = e.display || e.value
  return typeof e.password === 'string' ? `${text} / ${passwordText(e.password)}` : text
}

function groupEvidence(evidence) {
  const rows = []
  const weak = {}
  for (const e of evidence) {
    if (e.strength !== 'weak') {
      rows.push({ ...e, key: `${e.kind}:${e.value}:${e.password ?? ''}`, text: evidenceValue(e) })
      continue
    }
    const group = weak[e.kind]
    if (group) {
      group.values.push(e.display || e.value)
      group.members = Math.max(group.members, e.members)
      group.seen_outside = Math.min(group.seen_outside, e.seen_outside)
    } else {
      weak[e.kind] = { ...e, key: `weak:${e.kind}`, values: [e.display || e.value] }
      rows.push(weak[e.kind])
    }
  }
  return rows.map(r => (r.values ? { ...r, text: r.values.join(r.kind === 'tempo' ? ' · ' : ', ') } : r))
}

function CohesionLine({ cohesion, size }) {
  if (!cohesion?.level) return null
  return (
    <div className="flex items-center gap-2 flex-wrap text-[11px] text-text-muted mb-3 pb-3 border-b border-border/40">
      <ConfidenceTag level={cohesion.level} />
      <span>
        {formatNumber(cohesion.solid)} of {formatNumber(size)} members share strong evidence or several links
        {cohesion.loose > 0 ? ` · ${formatNumber(cohesion.loose)} hang on a single supporting link` : ''}
      </span>
      {cohesion.level === 'low' && <span className="text-text-muted">· {confidenceHint('low')}</span>}
    </div>
  )
}

function Evidence({ evidence, size, cohesion }) {
  const rows = useMemo(() => groupEvidence(evidence), [evidence])
  if (rows.length === 0) {
    return <Section title="Why these IPs are linked"><Empty>No shared evidence recorded.</Empty></Section>
  }
  return (
    <Section
      title="Why these IPs are linked"
      subtitle="Behaviour shared by several members. A strong link groups IPs on its own; supporting evidence only counts when several rare traits add up."
    >
      <CohesionLine cohesion={cohesion} size={size} />
      <div tabIndex={0} role="region" aria-label="Shared evidence" className="panel-scroll max-h-[420px] -mr-3 pr-1 divide-y divide-border/40">
        {rows.map(e => (
          <div key={e.key} className="flex items-start gap-3 py-2.5 first:pt-0 last:pb-0">
            <div className="w-28 shrink-0 pt-0.5"><StrengthTag strength={e.strength} /></div>
            <div className="min-w-0 flex-1">
              <div className="text-[11px] text-text-muted">{e.values?.length > 1 ? `${e.label} ×${e.values.length}` : e.label}</div>
              <div className="text-xs font-mono text-text-primary break-all">{e.text}</div>
            </div>
            <div className="text-right shrink-0">
              <div className="text-xs font-mono text-text-secondary">{formatNumber(e.members)}/{formatNumber(size)}</div>
              {e.seen_outside > 0 && <div className="text-[10px] text-text-muted">+{formatNumber(e.seen_outside)} outside</div>}
            </div>
          </div>
        ))}
      </div>
    </Section>
  )
}


function Commands({ commands, size }) {
  return (
    <Section title="Typical commands" subtitle="Most shared shell commands, one real example each">
      <div tabIndex={0} role="region" aria-label="Commands" className="space-y-1.5 panel-scroll max-h-[360px] -mr-3 pr-1">
        {commands.map(c => (
          <div key={c.normalized} className="flex items-start gap-3 rounded-lg bg-surface-tertiary/40 px-3 py-2">
            <code className="flex-1 min-w-0 text-[11px] font-mono text-text-primary break-all whitespace-pre-wrap" title={c.normalized}>{c.command}</code>
            <span className="text-[11px] font-mono text-text-muted shrink-0 whitespace-nowrap">{formatNumber(c.members)}/{formatNumber(size)}</span>
          </div>
        ))}
      </div>
    </Section>
  )
}


function Composition({ data }) {
  const v = data.verdicts || {}
  const boosted = (data.members || []).filter(m => m.boost > 0).length
  const activity = data.activity || {}
  const stages = data.stages
  const rows = stages ? [] : [
    ['Ran shell commands', activity.shell],
    ['Delivered a payload', activity.downloads],
    ['Logged in successfully', activity.logins],
  ].filter(([, n]) => n > 0)
  const pace = data.pace && PACE[data.pace.label]
  return (
    <Section title="Composition" subtitle={`Top score ${data.max_score || 0}${boosted ? ` · ${plural(boosted, 'IP')} boosted by membership` : ''}`}>
      <VerdictBar verdicts={v} total={data.size} className="w-full h-2" />
      <div className="grid grid-cols-3 gap-2 mt-3 text-center">
        {['malicious', 'suspicious', 'benign'].map(k => (
          <div key={k}>
            <div className="text-lg font-semibold font-mono text-text-primary">{formatNumber(v[k] || 0)}</div>
            <div className="text-[11px] text-text-muted capitalize">{k}</div>
          </div>
        ))}
      </div>
      {stages && (
        <div className="mt-4 pt-4 border-t border-border/50 space-y-2">
          <div className="text-[11px] text-text-muted">How far members got</div>
          {['recon', 'access', 'execution', 'payload'].map(k => {
            const n = stages[k] || 0
            const pct = data.size ? Math.round((n / data.size) * 100) : 0
            return (
              <div key={k} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-text-secondary">{STAGES[k].label}</span>
                  <span className="font-mono text-text-primary">{formatNumber(n)}/{formatNumber(data.size)}</span>
                </div>
                <div className="h-1 rounded-full bg-surface-tertiary overflow-hidden">
                  <div className={`h-full ${k === 'recon' ? 'bg-text-muted/60' : k === 'access' ? 'bg-verdict-suspicious' : 'bg-verdict-malicious'}`} style={{ width: `${pct}%` }} />
                </div>
              </div>
            )
          })}
        </div>
      )}
      {pace && (
        <div className="mt-4 pt-4 border-t border-border/50 text-xs space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-text-secondary" title={pace.hint}>Shell pace</span>
            <span className="font-medium text-text-primary" title={pace.hint}>{pace.label}</span>
          </div>
          <div className="text-[11px] text-text-muted">
            Median {formatSeconds(data.pace.median_s)} between commands over {formatNumber(data.pace.gaps)} gaps. A heuristic, not proof.
          </div>
        </div>
      )}
      {rows.length > 0 && (
        <div className="mt-4 pt-4 border-t border-border/50 space-y-1.5">
          {rows.map(([label, n]) => (
            <div key={label} className="flex items-center justify-between text-xs">
              <span className="text-text-secondary">{label}</span>
              <span className="font-mono text-text-primary">{formatNumber(n)}/{formatNumber(data.size)}</span>
            </div>
          ))}
        </div>
      )}
      {data.countries?.length > 0 && (
        <div className="mt-4 pt-4 border-t border-border/50">
          <div className="text-[11px] text-text-muted mb-1">Countries</div>
          <div className="panel-scroll max-h-[220px] -mr-3 pr-1">
            <RankedList
              items={data.countries.map(c => ({ value: c.code, count: c.count, name: c.name }))}
              renderLabel={r => `${countryFlag(r.value) || r.value} ${r.name}`}
            />
          </div>
        </div>
      )}
    </Section>
  )
}


function Members({ data }) {
  const [filter, setFilter] = useState('')
  const [shown, setShown] = useState(MEMBER_PAGE)
  const members = useMemo(() => data.members || [], [data.members])
  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    if (!needle) return members
    return members.filter(m => [m.ip, m.country, m.isp, networkLabel(m), m.verdict, ...(m.protocols || []), ...(m.sensors || [])]
      .filter(Boolean).join(' ').toLowerCase().includes(needle))
  }, [members, filter])

  return (
    <Section
      title="Member IPs"
      subtitle={data.members_truncated ? `Showing the ${formatNumber(members.length)} highest scores of ${formatNumber(data.size)}` : plural(members.length, 'IP')}
      actions={members.length > 10 && (
        <input
          type="search"
          value={filter}
          onChange={e => { setFilter(e.target.value); setShown(MEMBER_PAGE) }}
          placeholder="Filter…"
          aria-label="Filter members"
          className="w-40 bg-surface-tertiary border border-border rounded-lg px-2.5 py-1 text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:border-border-light"
        />
      )}
    >
      {rows.length === 0 ? (
        <Empty>No member matches.</Empty>
      ) : (
        <div className="panel-scroll overflow-x-auto max-h-[560px] -mx-5 border-t border-border">
          <table className="w-full text-sm">
            <thead className="sticky top-0 z-10 bg-surface-secondary">
              <tr className="border-b border-border bg-surface-tertiary/50 text-[11px] text-text-muted">
                <th className="px-5 py-2 text-left">IP</th>
                <th className="px-3 py-2 text-left">Threat</th>
                <th className="px-3 py-2 text-left">Origin</th>
                <th className="px-3 py-2 text-left">Protocols</th>
                <th className="px-3 py-2 text-right">Joined</th>
                <th className="px-5 py-2 text-right">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, shown).map(m => (
                <tr key={m.ip} className="border-b border-border/40 last:border-0">
                  <td className="px-5 py-2"><IpLink ip={m.ip} /></td>
                  <td className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <VerdictTag verdict={m.verdict} />
                      <span className="text-xs font-mono text-text-secondary tabular-nums">{m.score}</span>
                      {m.boost > 0 && (
                        <span className="text-[10px] font-mono text-accent-hover" title={`Base score ${m.base_score}, +${m.boost} for campaign membership`}>
                          +{m.boost}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2 text-xs text-text-secondary whitespace-nowrap max-w-[180px] truncate" title={[m.isp, networkLabel(m)].filter(Boolean).join(' · ')}>
                    {countryFlag(m.country_code) && <span className="mr-1.5">{countryFlag(m.country_code)}</span>}
                    {m.country || <span className="text-text-muted">private / unknown</span>}
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex flex-wrap gap-1">{(m.protocols || []).slice(0, 4).map(p => <ProtocolTag key={p} protocol={p} />)}</div>
                  </td>
                  <td className="px-3 py-2 text-right text-xs whitespace-nowrap" title={m.joined_at ? formatTimestampUTC(m.joined_at) : ''}>
                    {m.joined_at ? (
                      <span className={isRecent(m.joined_at) && data.status !== 'new' ? 'text-accent font-medium' : 'text-text-muted'}>{timeAgo(m.joined_at)}</span>
                    ) : <span className="text-text-muted">—</span>}
                  </td>
                  <td className="px-5 py-2 text-right text-xs text-text-muted whitespace-nowrap" title={formatTimestampUTC(m.last_seen)}>
                    {m.last_seen ? timeAgo(m.last_seen) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > shown && (
            <button
              onClick={() => setShown(n => n + MEMBER_PAGE * 2)}
              className="w-full py-2.5 text-xs font-semibold text-accent hover:bg-surface-hover/30 border-t border-border/50"
            >
              Show more ({formatNumber(rows.length - shown)} remaining)
            </button>
          )}
        </div>
      )}
    </Section>
  )
}


function CampaignSkeleton() {
  return (
    <div className="space-y-5 animate-fade-in">
      <div className="skeleton h-4 w-24" />
      <div className="skeleton h-28 rounded-xl" />
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 space-y-5">
          <div className="skeleton h-56 rounded-xl" />
          <div className="skeleton h-64 rounded-xl" />
        </div>
        <div className="space-y-5">
          <div className="skeleton h-48 rounded-xl" />
          <div className="skeleton h-40 rounded-xl" />
        </div>
      </div>
    </div>
  )
}
