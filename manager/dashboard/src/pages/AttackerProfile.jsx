import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { fetchAttacker, fetchInspektorStatus, saveNote, updateAlertsBulk } from '../api'
import { useInspektor } from '../context/InspektorContext'
import { AlertStatusTag, ProtocolTag, SeverityTag, TrustedTag, VerdictTag } from '../components/Tags'
import LoadError from '../components/LoadError'
import { useDocumentTitle, useRemote } from '../hooks'
import Password, { LoginPair, isSearchable, loginTerm } from '../components/Password'
import RankedList from '../components/RankedList'
import { CampaignTitle } from '../components/CampaignBits'
import { Empty, FilesPanel, IocPanel, Section } from '../components/Panels'
import { buildStixBundle, downloadJson } from '../stix'
import {
  copyText, countryFlag, formatDuration, formatNumber, formatTimestampUTC, mitreUrl, mqlTerm, networkLabel, timeAgo, timestampToMs,
  PROTOCOL_COLORS,
} from '../utils'

// Databases and tool servers are not a shell
const PROMPTS = { mcp: 'mcp> ', mysql: 'mysql> ', redis: 'redis> ' }
const TAG_STYLES = {
  download: 'bg-verdict-malicious/15 text-verdict-malicious',
  execution: 'bg-verdict-malicious/15 text-verdict-malicious',
  persistence: 'bg-verdict-suspicious/15 text-verdict-suspicious',
  destruction: 'bg-verdict-malicious/15 text-verdict-malicious',
  evasion: 'bg-verdict-suspicious/15 text-verdict-suspicious',
  recon: 'bg-accent/15 text-accent-hover',
}
const PRIVATE_IP = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i
const TIMELINE_BINS = 120
const REFRESH_INTERVAL = 60_000
const TABS = ['overview', 'sessions', 'events', 'indicators']


function timeOfDay(value) {
  const ms = timestampToMs(value)
  return Number.isFinite(ms) ? new Date(ms).toISOString().slice(11, 19) : '--:--:--'
}

function plural(n, word) {
  return `${formatNumber(n)} ${word}${n === 1 ? '' : 's'}`
}


export default function AttackerProfile() {
  const { ip } = useParams()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const [triageError, setTriageError] = useState(null)
  const [busy, setBusy] = useState(false)
  const tab = TABS.includes(searchParams.get('tab')) ? searchParams.get('tab') : 'overview'

  const { data, error, fresh, retry } = useRemote(useCallback(() => fetchAttacker(ip), [ip]), REFRESH_INTERVAL)
  useDocumentTitle(ip)
  useEffect(() => setTriageError(null), [ip])

  const setTab = next => {
    setSearchParams(prev => {
      const params = new URLSearchParams(prev)
      if (next === 'overview') params.delete('tab')
      else params.set('tab', next)
      return params
    }, { replace: true })
  }

  const triage = async (ids, status) => {
    if (!ids?.length) return
    setBusy(true)
    try {
      await updateAlertsBulk(ids, status)
      setTriageError(null)
      retry()
    } catch (err) {
      setTriageError(err)
    } finally {
      setBusy(false)
    }
  }

  if (!fresh) return <ProfileSkeleton />
  if (!data) {
    return (
      <div className="space-y-4 animate-fade-in">
        <BackLink />
        {error.status === 404 ? (
          <div className="glass-card p-8 text-center">
            <div className="font-mono text-text-primary">{ip}</div>
            <div className="text-sm text-text-muted mt-2">No event or threat record for this address.</div>
          </div>
        ) : <LoadError title={`Unable to load ${ip}`} message={error.message} onRetry={retry} />}
      </div>
    )
  }

  const threat = data.threat || {}
  const indicatorCount = data.iocs.urls.length + data.iocs.domains.length + data.iocs.ips.length + data.credentials.length
    + data.files.length
  const searchAll = () => navigate(`/search?q=${encodeURIComponent(mqlTerm('ip', data.ip))}&range=all`)
  const tabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'sessions', label: 'Sessions', count: data.sessions.length || null },
    { id: 'events', label: 'Events', count: data.total_events },
    { id: 'indicators', label: 'Indicators', count: indicatorCount || null },
  ]

  return (
    <div className="space-y-5 animate-fade-in">
      <BackLink />
      <Header data={data} threat={threat} onSearch={searchAll} />

      {error && <LoadError stale message={error.message} onRetry={retry} />}
      {triageError && (
        <div role="alert" className="glass-card p-3 text-sm text-verdict-malicious border-verdict-malicious/20">
          The alerts were not updated: {triageError.message}
        </div>
      )}

      <nav className="flex gap-1 border-b border-border overflow-x-auto scrollbar-none" role="tablist">
        {tabs.map(t => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`px-3 pb-2.5 pt-1 -mb-px text-[13px] font-medium border-b-2 whitespace-nowrap transition-colors ${
              tab === t.id ? 'border-accent text-text-primary' : 'border-transparent text-text-muted hover:text-text-secondary'
            }`}
          >
            {t.label}
            {t.count != null && <span className="ml-1.5 text-[11px] tabular-nums text-text-muted">{formatNumber(t.count)}</span>}
          </button>
        ))}
      </nav>

      {tab === 'overview' && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5 items-start">
          <div className="xl:col-span-2 space-y-5 min-w-0">
            {data.trusted
              ? <TrustedPanel ip={data.ip} trusted={data.trusted} />
              : <ScoreBreakdown rows={data.score_breakdown} threat={threat} campaign={data.campaign} />}
            <ActivityTimeline events={data.events} truncated={data.events_truncated} total={data.total_events} />
          </div>
          <div className="space-y-5 min-w-0">
            {data.bait?.length > 0 && <BaitPanel bait={data.bait} />}
            {!data.trusted && <AlertsPanel alerts={data.alerts} busy={busy} onTriage={triage} />}
            {data.agent_clues?.length > 0 && <AgentClues clues={data.agent_clues} />}
            <NoteEditor ip={data.ip} initial={data.note} />
          </div>
        </div>
      )}

      {tab === 'sessions' && <ShellSessions sessions={data.sessions} />}

      {tab === 'events' && <RecentEvents events={data.events} total={data.total_events} onSearch={searchAll} />}

      {tab === 'indicators' && <Indicators data={data} />}
    </div>
  )
}


function BackLink() {
  return (
    <Link to="/attackers" className="inline-flex items-center gap-1 text-xs text-text-muted hover:text-text-primary transition-colors">
      ← Attackers
    </Link>
  )
}


function Header({ data, threat, onSearch }) {
  const navigate = useNavigate()
  const { send, busy: inspektorBusy } = useInspektor()
  const [inspektorReady, setInspektorReady] = useState(false)
  const [copied, setCopied] = useState(false)
  const geo = data.geo || {}
  const flag = countryFlag(geo.country_code)
  const isPublic = !PRIVATE_IP.test(data.ip)
  const score = threat['protocol-score']
  const scoreTone = score >= 70 ? 'text-verdict-malicious' : score >= 30 ? 'text-verdict-suspicious' : 'text-verdict-benign'
  const place = [geo.city, geo.country].filter(Boolean).join(', ') || (isPublic ? 'Unknown location' : 'Private network')

  useEffect(() => {
    let cancelled = false
    fetchInspektorStatus().then(s => { if (!cancelled) setInspektorReady(Boolean(s?.enabled && s?.configured && s?.ready)) })
    return () => { cancelled = true }
  }, [])

  const copyIp = async () => {
    if (await copyText(data.ip)) {
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    }
  }

  const askInspektor = () => {
    send(`Investigate attacker ${data.ip}: summarise what it did on the honeypots, how far it got, its likely objective and what I should do about it. Take my analyst note into account if there is one.`)
    navigate('/inspektor')
  }

  const exportStix = async () => {
    const seen = { first_seen: data.first_seen, last_seen: data.last_seen }
    downloadJson(await buildStixBundle([{ ...seen, ...threat, ip: data.ip, files: data.files }]), `melissae-ioc_${data.ip.replace(/[^\w.-]/g, '_')}.json`)
  }

  return (
    <div className="glass-card p-5 flex flex-col md:flex-row md:items-center gap-5">
      <div className="flex items-center gap-5 min-w-0 flex-1">
        <div className="shrink-0 w-20 text-center">
          <div className={`text-4xl font-semibold font-mono leading-none ${Number.isFinite(score) ? scoreTone : 'text-text-muted'}`}>
            {Number.isFinite(score) ? score : '—'}
          </div>
          <div className="text-[11px] text-text-muted mt-1.5">score</div>
        </div>
        <div className="min-w-0 space-y-1.5">
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-xl font-semibold font-mono text-text-primary break-all">{data.ip}</h1>
            {threat.verdict && <VerdictTag verdict={threat.verdict} />}
            {data.trusted && <TrustedTag entry={data.trusted} />}
            <button onClick={copyIp} className="text-[11px] text-text-muted hover:text-text-primary" title="Copy IP" aria-label="Copy IP">
              {copied ? '✓ copied' : 'copy'}
            </button>
          </div>
          <div className="text-xs text-text-secondary truncate">
            {flag && <span className="mr-1.5">{flag}</span>}
            {place}
            {(geo.org || geo.isp) && <span className="text-text-muted"> · {geo.org || geo.isp}</span>}
          </div>
          {geo.asn && (
            <div className="text-xs text-text-muted truncate">
              Network{' '}
              <Link
                to={`/attackers?filter=AS${geo.asn}`}
                className="font-mono text-accent hover:underline"
                title="Show the attackers of this network"
              >
                {networkLabel(geo)}
              </Link>
            </div>
          )}
          {data.campaign && (
            <Link
              to={`/campaigns/${data.campaign.id}`}
              className="inline-flex items-center gap-1.5 max-w-full rounded-md bg-accent/10 hover:bg-accent/20 px-2 py-0.5 text-[11px] text-accent-hover transition-colors"
              title="Open the campaign this address was linked to"
            >
              <span className="font-semibold shrink-0">Campaign #{data.campaign.id}</span>
              <CampaignTitle campaign={data.campaign} kindClass="text-accent-hover" focusClass="font-mono text-text-secondary" />
              <span className="text-text-muted shrink-0">· {plural(data.campaign.size, 'IP')}</span>
            </Link>
          )}
          <div className="flex items-center gap-x-3 gap-y-1 flex-wrap text-[11px] text-text-muted">
            <span title={formatTimestampUTC(data.first_seen)}>First seen {timeAgo(data.first_seen)}</span>
            <span title={formatTimestampUTC(data.last_seen)}>Last seen {timeAgo(data.last_seen)}</span>
            {data.sensors.length > 0 && <span title={data.sensors.join(', ')}>{plural(data.sensors.length, 'sensor')}</span>}
            <span className="flex gap-1">{data.protocols.map(p => <ProtocolTag key={p} protocol={p} />)}</span>
          </div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 md:justify-end">
        {inspektorReady && <button onClick={askInspektor} disabled={inspektorBusy} className="btn-primary">Ask Inspektor</button>}
        <button onClick={onSearch} className="btn">All logs</button>
        {!data.trusted && <button onClick={exportStix} className="btn">Export STIX</button>}
        {isPublic && <LookupMenu ip={data.ip} />}
      </div>
    </div>
  )
}

function LookupMenu({ ip }) {
  const links = [
    ['AbuseIPDB', `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`],
    ['Shodan', `https://www.shodan.io/host/${encodeURIComponent(ip)}`],
    ['VirusTotal', `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}`],
  ]
  return (
    <details className="relative">
      <summary className="btn list-none cursor-pointer select-none [&::-webkit-details-marker]:hidden">Look up ▾</summary>
      <div className="absolute right-0 mt-1 z-20 min-w-[160px] rounded-lg border border-border bg-surface-secondary shadow-lg py-1">
        {links.map(([label, href]) => (
          <a
            key={label}
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            title="Opens a third-party site: the IP is sent to it"
            className="block px-3 py-1.5 text-xs text-text-secondary hover:bg-surface-hover hover:text-text-primary"
          >
            {label} ↗
          </a>
        ))}
      </div>
    </details>
  )
}


function TrustedPanel({ ip, trusted }) {
  return (
    <Section title="Trusted address" subtitle="No alert, no score, no campaign and no STIX export. Its logs are kept.">
      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-xs">
        <dt className="text-text-muted">Listed as</dt>
        <dd className="font-mono text-text-primary break-all">{trusted.entry}</dd>
        {trusted.comment && (
          <>
            <dt className="text-text-muted">Comment</dt>
            <dd className="text-text-primary break-words">{trusted.comment}</dd>
          </>
        )}
        <dt className="text-text-muted">Added</dt>
        <dd className="text-text-primary">{formatTimestampUTC(trusted.added_at)}</dd>
      </dl>
      <p className="mt-4 text-xs text-text-secondary">
        To make {trusted.entry === ip ? 'it' : 'this range'} count again, run this command on the manager host:
      </p>
      <code className="mt-2 block rounded-lg border border-border bg-surface-tertiary px-3 py-2 text-xs text-text-primary break-all">
        ./melissae-manager.sh trusted remove {trusted.entry}
      </code>
    </Section>
  )
}


function BaitPanel({ bait }) {
  return (
    <Section title="Bait account" subtitle="An account that only the MCP and web honeypots give away.">
      <ul className="space-y-3">
        {bait.map(b => (
          <li key={b.user} className="text-xs space-y-1">
            <Link to={`/search?q=${encodeURIComponent(mqlTerm('bait', b.user))}&range=all`} className="font-mono text-[13px] text-text-primary hover:text-accent-hover break-all" title="Show every address that read or used this account">
              {b.user}
            </Link>
            {b.read_at && <div className="text-text-secondary">Read on the {b.read_on === 'http' ? 'web' : 'MCP'} honeypot {formatTimestampUTC(b.read_at)}</div>}
            {b.used_at && (
              <div className="text-verdict-malicious">
                Tried to log in with it ({b.protocols.map(p => p.toUpperCase()).join(', ')}) {formatTimestampUTC(b.used_at)}
              </div>
            )}
            {b.used_at && !b.read_at && <div className="text-text-muted">No read by this address in the logs: another one probably passed it on.</div>}
          </li>
        ))}
      </ul>
    </Section>
  )
}

function AgentClues({ clues }) {
  return (
    <Section title="AI agent clues" subtitle="Declared by the client or measured. They prove nothing on their own and do not change the score.">
      <ul className="divide-y divide-border/40">
        {clues.map(c => (
          <li key={`${c.label}:${c.evidence}`} className="py-2.5 first:pt-0 last:pb-0">
            <div className="flex items-baseline justify-between gap-3">
              <span className="text-[13px] text-text-primary">{c.label}</span>
              {c.first_seen && <span className="text-[11px] text-text-muted shrink-0" title={formatTimestampUTC(c.first_seen)}>{timeAgo(c.first_seen)}</span>}
            </div>
            <div className="text-[11px] text-text-secondary break-words">{c.evidence}</div>
          </li>
        ))}
      </ul>
    </Section>
  )
}

function ScoreBreakdown({ rows, threat, campaign }) {
  const boost = Number(threat.campaign?.boost) > 0 ? Number(threat.campaign.boost) : 0
  const total = rows.reduce((sum, r) => sum + r.contribution, 0) + boost
  const reasons = Array.isArray(threat.reasons) ? threat.reasons : []
  const mitre = threat.mitre || []
  const subtitle = rows.length > 0
    ? `Rule score + 5·log₂(hits) per rule (at most +15 for low and medium)${boost ? ' + campaign boost' : ''}, capped at 100`
    : boost ? 'No detection rule matched: the score comes from campaign membership' : 'No detection rule matched this address'
  const campaignId = campaign?.id ?? threat.campaign?.id
  return (
    <Section title="Why this verdict" subtitle={subtitle}>
      {rows.length > 0 || boost > 0 ? (
        <div className="panel-scroll max-h-[320px] -mr-3 pr-1 divide-y divide-border/40">
          {rows.map(r => (
            <div key={r.id} className="flex items-center gap-3 py-2 first:pt-0 last:pb-0">
              <SeverityTag severity={r.severity} />
              <div className="min-w-0 flex-1">
                <div className="text-[13px] text-text-primary truncate">{r.name || r.id}</div>
                <div className="text-[11px] text-text-muted">{r.id} · {plural(r.count || 0, 'hit')} · last {timeAgo(r.last_seen)}</div>
              </div>
              <div className="w-28 h-1.5 rounded-full bg-surface-tertiary overflow-hidden shrink-0 hidden sm:block">
                <div className="h-full rounded-full bg-verdict-malicious/70" style={{ width: `${Math.min(100, (r.contribution / Math.max(total, 100)) * 100)}%` }} />
              </div>
              <span className="text-xs font-mono text-text-secondary w-12 text-right shrink-0">+{r.contribution}</span>
            </div>
          ))}
          {boost > 0 && (
            <div className="flex items-center gap-3 py-2 first:pt-0 last:pb-0">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap text-accent-hover">
                <span className="w-1.5 h-1.5 rounded-full bg-accent" aria-hidden="true" />
                Campaign
              </span>
              <div className="min-w-0 flex-1">
                <Link to={`/campaigns/${campaignId}`} className="block text-[13px] text-text-primary hover:text-accent-hover truncate">
                  Member of campaign #{campaignId}{(campaign?.name || threat.campaign?.name) ? ` · ${campaign?.name || threat.campaign.name}` : ''}
                </Link>
                <div className="text-[11px] text-text-muted">
                  Another member scored {threat.campaign?.peer_max_score ?? '≥ 70'} (malicious)
                </div>
              </div>
              <div className="w-28 h-1.5 rounded-full bg-surface-tertiary overflow-hidden shrink-0 hidden sm:block">
                <div className="h-full rounded-full bg-accent/70" style={{ width: `${Math.min(100, (boost / Math.max(total, 100)) * 100)}%` }} />
              </div>
              <span className="text-xs font-mono text-text-secondary w-12 text-right shrink-0">+{boost}</span>
            </div>
          )}
        </div>
      ) : reasons.length > 0 ? (
        <ul className="list-disc list-inside text-xs text-text-secondary space-y-1">
          {reasons.map((r, i) => <li key={i}>{r}</li>)}
        </ul>
      ) : null}
      {mitre.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 mt-4 pt-4 border-t border-border/50">
          <span className="text-[11px] text-text-muted mr-1">MITRE ATT&CK</span>
          {mitre.map(t => (
            <a key={t} href={mitreUrl(t)} target="_blank" rel="noopener noreferrer"
              className="px-1.5 py-0.5 rounded text-[11px] font-mono bg-surface-tertiary text-text-secondary hover:text-text-primary">
              {t}
            </a>
          ))}
        </div>
      )}
    </Section>
  )
}


function ActivityTimeline({ events, truncated, total }) {
  const lanes = useMemo(() => {
    const times = events.map(e => timestampToMs(e.timestamp))
    const valid = times.filter(Number.isFinite)
    if (valid.length === 0) return null
    const min = Math.min(...valid)
    const max = Math.max(...valid)
    const span = Math.max(max - min, 1)
    const byProto = {}
    events.forEach((e, i) => {
      const t = times[i]
      if (!Number.isFinite(t)) return
      const p = e.protocol || 'other'
      const lane = byProto[p] || (byProto[p] = { protocol: p, bins: new Array(TIMELINE_BINS).fill(0), count: 0 })
      lane.bins[Math.min(TIMELINE_BINS - 1, Math.floor(((t - min) / span) * TIMELINE_BINS))]++
      lane.count++
    })
    return { min, max, lanes: Object.values(byProto).sort((a, b) => b.count - a.count) }
  }, [events])

  if (!lanes) return null
  return (
    <Section
      title="Activity timeline"
      subtitle={`${formatDuration(lanes.max - lanes.min)} of activity${truncated ? ` · latest ${formatNumber(events.length)} of ${formatNumber(total)} events` : ''}`}
    >
      <div className="space-y-2">
        {lanes.lanes.map(l => {
          const peak = Math.max(...l.bins)
          return (
            <div key={l.protocol} className="flex items-center gap-3">
              <span className="w-16 shrink-0"><ProtocolTag protocol={l.protocol} /></span>
              <div className="flex-1 h-5 flex items-stretch gap-px rounded bg-surface-tertiary/60 overflow-hidden">
                {l.bins.map((n, i) => (
                  <span
                    key={i}
                    className="flex-1"
                    style={n ? { backgroundColor: PROTOCOL_COLORS[l.protocol] || '#7f8ea3', opacity: 0.25 + 0.75 * (n / peak) } : undefined}
                  />
                ))}
              </div>
              <span className="w-12 text-right text-xs font-mono text-text-secondary shrink-0">{formatNumber(l.count)}</span>
            </div>
          )
        })}
      </div>
      <div className="flex justify-between mt-2 pl-[4.75rem] pr-[3.75rem] text-[10px] text-text-muted font-mono">
        <span>{formatTimestampUTC(new Date(lanes.min).toISOString())}</span>
        <span>{formatTimestampUTC(new Date(lanes.max).toISOString())}</span>
      </div>
    </Section>
  )
}


function ShellSessions({ sessions }) {
  if (sessions.length === 0) {
    return <div className="glass-card"><Empty>This attacker never ran a command nor called an MCP tool.</Empty></div>
  }
  const firstWithCommands = sessions.findIndex(s => s.commands.length > 0)
  return (
    <div className="space-y-4">
      {sessions.map((s, i) => <SessionCard key={s.protocol} session={s} defaultOpen={i === firstWithCommands} />)}
    </div>
  )
}

function SessionCard({ session, defaultOpen }) {
  const cmds = session.commands
  const [open, setOpen] = useState(defaultOpen)
  const [playing, setPlaying] = useState(false)
  const [revealed, setRevealed] = useState(null)
  const shownCount = revealed ?? cmds.length
  const termRef = useRef(null)
  const tags = [...new Set(cmds.flatMap(c => c.tags))]
  const host = session.sensors[0] || 'honeypot'

  useEffect(() => {
    if (!playing) return undefined
    if (revealed >= cmds.length) {
      setPlaying(false)
      setRevealed(null)
      return undefined
    }
    const prev = revealed > 0 ? timestampToMs(cmds[revealed - 1].timestamp) : NaN
    const next = timestampToMs(cmds[revealed].timestamp)
    const gap = Number.isFinite(next - prev) ? Math.min(1500, Math.max(250, (next - prev) / 8)) : 300
    const t = setTimeout(() => setRevealed(r => r + 1), gap)
    return () => clearTimeout(t)
  }, [playing, revealed, cmds])

  useEffect(() => {
    if (playing && termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight
  }, [revealed, playing])

  const replay = () => {
    setOpen(true)
    setRevealed(0)
    setPlaying(true)
  }
  const stop = () => {
    setPlaying(false)
    setRevealed(null)
  }

  const facts = [
    plural(session.visits, 'visit'),
    plural(cmds.length, session.protocol === 'mcp' ? 'tool call' : 'command'),
    session.failed_logins > 0 && `${formatNumber(session.failed_logins)} failed login${session.failed_logins > 1 ? 's' : ''}`,
  ].filter(Boolean)

  return (
    <div className="glass-card overflow-hidden">
      <div className="px-5 py-4 flex flex-wrap items-center gap-x-4 gap-y-2">
        <button
          onClick={() => setOpen(o => !o)}
          disabled={cmds.length === 0}
          className="flex items-center gap-3 min-w-0 text-left disabled:cursor-default"
          aria-expanded={open}
        >
          {cmds.length > 0 && (
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5"
              className={`text-text-muted shrink-0 transition-transform ${open ? 'rotate-90' : ''}`}>
              <polyline points="9 18 15 12 9 6" />
            </svg>
          )}
          <ProtocolTag protocol={session.protocol} />
          <span className="text-xs text-text-secondary">
            {formatTimestampUTC(session.start)}
            {session.end !== session.start && <span className="text-text-muted"> → {formatTimestampUTC(session.end)}</span>}
          </span>
        </button>
        <span className="text-[11px] text-text-muted">{facts.join(' · ')}</span>
        {session.successful_logins > 0 && (
          <span className="text-[11px] text-verdict-suspicious">
            {formatNumber(session.successful_logins)} successful login{session.successful_logins > 1 ? 's' : ''}
          </span>
        )}
        <span className="flex-1" />
        {cmds.length > 0 && (
          <button onClick={playing ? stop : replay} className="btn py-1">{playing ? '■ Stop' : '▶ Replay'}</button>
        )}
      </div>

      {(session.users.length > 0 || session.cves.length > 0 || tags.length > 0) && (
        <div className="px-5 pb-4 -mt-1 flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px] text-text-muted">
          {session.users.length > 0 && (
            <span title={session.users.join(', ')}>
              Users <span className="font-mono text-text-secondary">{session.users.slice(0, 4).join(', ')}</span>
              {session.users.length > 4 && ` +${session.users.length - 4}`}
            </span>
          )}
          {session.cves.map(c => <span key={c} className="font-semibold text-verdict-malicious">{c}</span>)}
          {tags.length > 0 && <span className="flex flex-wrap gap-1">{tags.map(t => <CmdTag key={t} tag={t} />)}</span>}
        </div>
      )}

      {open && cmds.length > 0 && (
        <div ref={termRef} tabIndex={0} role="region" aria-label="Commands of the session" className="bg-[#05080b] border-t border-border px-5 py-3 font-mono text-[12px] leading-relaxed max-h-[520px] overflow-y-auto">
          {cmds.slice(0, shownCount).map((c, i) => {
            const newVisit = i === 0 || c.visit !== cmds[i - 1].visit
            return (
              <div key={i}>
                {newVisit && (
                  <div className={`flex items-center gap-3 text-[11px] text-text-muted select-none ${i === 0 ? 'mb-2' : 'my-3'}`}>
                    <span>Visit {c.visit} · {formatTimestampUTC(c.timestamp)}</span>
                    {i > 0 && <span>({formatDuration(timestampToMs(c.timestamp) - timestampToMs(cmds[i - 1].timestamp))} later)</span>}
                    <span className="flex-1 border-t border-border/60" />
                  </div>
                )}
                <div className="flex gap-3">
                  <span className="text-text-muted shrink-0 select-none tabular-nums">{timeOfDay(c.timestamp)}</span>
                  <div className="min-w-0 flex-1">
                    <span className="text-verdict-benign select-none">
                      {PROMPTS[session.protocol] && !c.user ? c.sensor_id || host : `${c.user || session.users[0] || 'root'}@${c.sensor_id || host}`}
                    </span>
                    <span className="text-text-muted select-none">{PROMPTS[session.protocol] ? ` ${PROMPTS[session.protocol]}` : ':~$ '}</span>
                    <span className="text-text-primary break-all whitespace-pre-wrap">{c.command}</span>
                    {c.tags.length > 0 && (
                      <span className="ml-2 inline-flex gap-1 align-middle">{c.tags.map(t => <CmdTag key={t} tag={t} />)}</span>
                    )}
                  </div>
                </div>
              </div>
            )
          })}
          {playing && <span className="inline-block w-2 h-4 bg-text-secondary animate-pulse align-middle ml-[4.5rem]" />}
        </div>
      )}
    </div>
  )
}

function CmdTag({ tag }) {
  return (
    <span className={`px-1.5 py-px rounded text-[11px] font-medium ${TAG_STYLES[tag] || 'bg-surface-tertiary text-text-muted'}`}>
      {tag}
    </span>
  )
}


function RecentEvents({ events, total, onSearch }) {
  const latest = useMemo(() => [...events].reverse().slice(0, 200), [events])
  const withPasswords = latest.some(e => typeof e.password === 'string')
  return (
    <Section
      title="Latest events"
      subtitle={`${formatNumber(latest.length)} most recent of ${formatNumber(total)}`}
      actions={<button onClick={onSearch} className="text-[11px] font-semibold text-accent hover:text-accent-hover">Open in Search →</button>}
    >
      <div tabIndex={0} role="region" aria-label="Events" className="overflow-x-auto panel-scroll max-h-[640px] -mx-5">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-surface-secondary">
            <tr className="text-[11px] text-text-muted border-b border-border">
              <th className="px-5 py-2 text-left font-medium">Time (UTC)</th>
              <th className="px-2 py-2 text-left font-medium">Protocol</th>
              <th className="px-2 py-2 text-left font-medium">Sensor</th>
              <th className="px-2 py-2 text-left font-medium">User</th>
              {withPasswords && <th className="px-2 py-2 text-left font-medium">Password</th>}
              <th className="px-2 py-2 pr-5 text-left font-medium">Action</th>
            </tr>
          </thead>
          <tbody>
            {latest.map((e, i) => (
              <tr key={i} className="border-b border-border/30">
                <td className="px-5 py-1.5 font-mono text-text-muted whitespace-nowrap">{formatTimestampUTC(e.timestamp).replace(' UTC', '')}</td>
                <td className="px-2 py-1.5"><ProtocolTag protocol={e.protocol} /></td>
                <td className="px-2 py-1.5 font-mono text-text-muted whitespace-nowrap">{e.sensor_id || ''}</td>
                <td className="px-2 py-1.5 font-mono text-text-secondary max-w-[220px] truncate" title={e.user}>{e.user || ''}</td>
                {withPasswords && <td className="px-2 py-1.5 font-mono text-text-secondary max-w-[220px] truncate" title={e.password}><Password value={e.password} /></td>}
                <td className="px-2 py-1.5 pr-5 text-text-primary min-w-[240px]">
                  <span className="line-clamp-4 break-all" title={e.action?.length > 160 ? e.action : undefined}>
                    {e.cve && <span className="float-right ml-1.5 text-verdict-malicious font-semibold">{e.cve}</span>}
                    {e.action}
                    {e.path && <span className="text-text-muted"> {e.path}</span>}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  )
}


function NoteEditor({ ip, initial }) {
  const [text, setText] = useState(initial?.text || '')
  const [saved, setSaved] = useState(initial || { text: '', updated_at: null })
  const [state, setState] = useState('idle')
  const dirty = text.trim() !== (saved.text || '')

  // A refresh brings the note of a teammate, never over a text being written
  useEffect(() => {
    if (dirty || state === 'saving') return
    setText(initial?.text || '')
    setSaved(initial || { text: '', updated_at: null })
  }, [initial?.updated_at]) // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    setState('saving')
    try {
      const note = await saveNote(ip, text)
      setSaved(note)
      setText(note.text)
      setState('idle')
    } catch (err) {
      setState(err.message)
    }
  }

  return (
    <Section title="Analyst note" subtitle="Shared with the team and read by Inspektor">
      <textarea
        aria-label="Note about this attacker"
        value={text}
        onChange={e => setText(e.target.value)}
        onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && dirty) save() }}
        maxLength={4000}
        rows={4}
        placeholder="e.g. Known Shodan crawler, ignore · Escalated to SOC ticket #123"
        className="w-full bg-surface-tertiary border border-border rounded-lg px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent/50 resize-y"
      />
      <div className="flex items-center justify-between mt-2 gap-3">
        <span className="text-[11px] text-text-muted">
          {state !== 'idle' && state !== 'saving'
            ? <span className="text-verdict-malicious">{state}</span>
            : saved.updated_at ? `Saved ${timeAgo(saved.updated_at)}` : 'Ctrl+Enter to save'}
        </span>
        <button onClick={save} disabled={!dirty || state === 'saving'} className="btn py-1 disabled:opacity-40">
          {state === 'saving' ? 'Saving…' : !text.trim() && saved.text ? 'Delete note' : 'Save note'}
        </button>
      </div>
    </Section>
  )
}


function AlertsPanel({ alerts, busy, onTriage }) {
  const newIds = alerts.flatMap(a => a.new_ids)
  const activeIds = alerts.flatMap(a => a.active_ids)
  return (
    <Section
      title="Alerts"
      subtitle={alerts.length === 0 ? 'No alert for this address' : `${activeIds.length} active · ${newIds.length} new`}
      actions={activeIds.length > 0 && (
        <div className="flex gap-1.5">
          {newIds.length > 0 && <TriageButton disabled={busy} onClick={() => onTriage(newIds, 'acknowledged')}>Ack all</TriageButton>}
          <TriageButton disabled={busy} onClick={() => onTriage(activeIds, 'resolved')}>Resolve all</TriageButton>
        </div>
      )}
    >
      {alerts.length > 0 && (
        <div className="panel-scroll max-h-[420px] -mr-3 pr-1 divide-y divide-border/40">
          {alerts.map(a => {
            const status = a.new_ids.length ? 'new' : a.active_ids.length ? 'acknowledged' : 'resolved'
            return (
              <div key={a.rule_id} className="py-2.5 first:pt-0 space-y-1.5">
                <div className="flex items-start gap-2">
                  <SeverityTag severity={a.severity} />
                  <div className="text-[13px] text-text-primary min-w-0 flex-1" title={a.rule_id}>{a.rule_name}</div>
                </div>
                <div className="flex items-center gap-2">
                  <AlertStatusTag status={status} />
                  <span className="text-[11px] text-text-muted tabular-nums flex-1 min-w-0 truncate">×{a.count} · last {timeAgo(a.last_seen)}</span>
                  {a.new_ids.length > 0 && <TriageButton disabled={busy} onClick={() => onTriage(a.new_ids, 'acknowledged')}>Ack</TriageButton>}
                  {a.active_ids.length > 0
                    ? <TriageButton disabled={busy} onClick={() => onTriage(a.active_ids, 'resolved')}>Resolve</TriageButton>
                    : <TriageButton disabled={busy} onClick={() => onTriage(a.resolved_ids, 'new')}>Reopen</TriageButton>}
                </div>
              </div>
            )
          })}
        </div>
      )}
    </Section>
  )
}

function TriageButton({ children, ...props }) {
  return (
    <button {...props} className="btn-row shrink-0">
      {children}
    </button>
  )
}


function Indicators({ data }) {
  const hasIocs = data.iocs.urls.length + data.iocs.domains.length + data.iocs.ips.length > 0
  const other = otherActivityBlocks(data)
  if (!hasIocs && data.files.length === 0 && data.credentials.length === 0 && data.logins.length === 0 && other.length === 0) {
    return <div className="glass-card"><Empty>No indicator extracted for this attacker.</Empty></div>
  }
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-start">
      {data.files.length > 0 && (
        <FilesPanel
          files={data.files.map(f => ({ ...f, names: f.paths }))}
          note={f => (f.other_ips > 0 ? `Also dropped by ${plural(f.other_ips, 'other IP')}` : 'Only dropped by this IP')}
        />
      )}
      {hasIocs && <IocPanel iocs={data.iocs} />}
      {data.credentials.length > 0 && <CredentialsPanel credentials={data.credentials} />}
      {data.logins.length > 0 && <LoginsPanel ip={data.ip} logins={data.logins} />}
      {data.passwords.length > 0 && <PasswordsPanel ip={data.ip} passwords={data.passwords} />}
      {other.length > 0 && <OtherActivity ip={data.ip} blocks={other} />}
    </div>
  )
}

function CredentialsPanel({ credentials }) {
  return (
    <Section title="Credentials tried" subtitle={plural(credentials.length, 'account')}>
      <div className="panel-scroll max-h-[360px] -mr-3 pr-1 divide-y divide-border/40">
        {credentials.map(c => (
          <div key={`${c.protocol}-${c.user}`} className="flex items-center gap-2 py-1.5 text-xs">
            <ProtocolTag protocol={c.protocol} />
            <span className="flex-1 min-w-0 font-mono text-text-primary truncate">{c.user}</span>
            <span className="font-mono text-text-muted">×{c.attempts}</span>
            {c.success
              ? <span className="text-[11px] font-medium text-verdict-suspicious">accepted</span>
              : <span className="text-[11px] text-text-muted">failed</span>}
          </div>
        ))}
      </div>
    </Section>
  )
}

function useAttackerSearch(ip) {
  const navigate = useNavigate()
  return q => navigate(`/search?q=${encodeURIComponent(`${mqlTerm('ip', ip)} AND ${q}`)}&range=all`)
}

function LoginsPanel({ ip, logins }) {
  const go = useAttackerSearch(ip)
  return (
    <Section title="Username and password pairs" subtitle={plural(logins.length, 'pair')}>
      <div className="panel-scroll max-h-[360px] -mr-3 pr-1 divide-y divide-border/40">
        {logins.map(login => {
          const term = loginTerm(login)
          const text = <LoginPair user={login.user} password={login.password} />
          return (
            <div key={JSON.stringify([login.user, login.password])} className="flex items-center gap-2 py-1.5 text-xs">
              {login.protocols.map(p => <ProtocolTag key={p} protocol={p} />)}
              {term
                ? <button onClick={() => go(term)} className="flex-1 min-w-0 text-left font-mono text-text-primary truncate hover:text-accent-hover">{text}</button>
                : <span className="flex-1 min-w-0 font-mono text-text-primary truncate">{text}</span>}
              <span className="font-mono text-text-muted">×{login.attempts}</span>
              {login.success
                ? <span className="text-[11px] font-medium text-verdict-suspicious">accepted</span>
                : <span className="text-[11px] text-text-muted">failed</span>}
            </div>
          )
        })}
      </div>
    </Section>
  )
}

function PasswordsPanel({ ip, passwords }) {
  const go = useAttackerSearch(ip)
  return (
    <Section title="Passwords tried" subtitle={`${passwords.length} most used`}>
      <div className="panel-scroll max-h-[360px] -mr-3 pr-1">
        <RankedList
          items={passwords.map(p => ({ ...p, searchable: isSearchable(p.value) }))}
          accent="#c4a36a"
          onSelect={p => go(mqlTerm('password', p.value))}
          renderLabel={p => <Password value={p.value} />}
        />
      </div>
    </Section>
  )
}


function otherActivityBlocks(data) {
  const blocks = []
  if (data.http.paths.length) blocks.push({ key: 'paths', label: 'HTTP paths', items: data.http.paths, accent: PROTOCOL_COLORS.http, term: r => mqlTerm('path', r.value) })
  if (data.http.user_agents.length) blocks.push({ key: 'ua', label: 'User agents', items: data.http.user_agents, accent: PROTOCOL_COLORS.http, term: r => mqlTerm('user-agent', r.value) })
  if (data.ftp_files.length) blocks.push({ key: 'ftp', label: 'FTP file operations', items: data.ftp_files, accent: PROTOCOL_COLORS.ftp })
  if (data.mqtt.length) blocks.push({ key: 'mqtt', label: 'MQTT', items: data.mqtt, accent: PROTOCOL_COLORS.mqtt })
  if (data.modbus_writes > 0) blocks.push({ key: 'modbus', modbusWrites: data.modbus_writes })
  return blocks
}

function OtherActivity({ ip, blocks }) {
  const go = useAttackerSearch(ip)
  return (
    <Section title="Other activity">
      <div className="panel-scroll max-h-[360px] -mr-3 pr-1 space-y-4">
        {blocks.map(b => b.modbusWrites ? (
          <button key={b.key} onClick={() => go('protocol:modbus AND action:write')} className="text-xs text-verdict-suspicious hover:underline">
            {plural(b.modbusWrites, 'Modbus write request')} →
          </button>
        ) : (
          <div key={b.key}>
            <div className="text-[11px] text-text-muted mb-1">{b.label}</div>
            <RankedList items={b.items} accent={b.accent} onSelect={b.term ? r => go(b.term(r)) : undefined} />
          </div>
        ))}
      </div>
    </Section>
  )
}


function ProfileSkeleton() {
  return (
    <div className="space-y-5 animate-fade-in">
      <div className="skeleton h-4 w-24" />
      <div className="skeleton h-28 rounded-xl" />
      <div className="skeleton h-8 w-96 rounded-lg" />
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 space-y-5">
          <div className="skeleton h-48 rounded-xl" />
          <div className="skeleton h-40 rounded-xl" />
        </div>
        <div className="space-y-5">
          <div className="skeleton h-56 rounded-xl" />
          <div className="skeleton h-40 rounded-xl" />
        </div>
      </div>
    </div>
  )
}
