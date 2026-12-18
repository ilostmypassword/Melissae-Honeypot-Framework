import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { fetchAttacker, fetchInspektorStatus, saveNote, updateAlertsBulk } from '../api'
import { useInspektor } from '../context/InspektorContext'
import { AlertStatusTag, ProtocolTag, SeverityTag, VerdictTag } from '../components/Tags'
import RankedList from '../components/RankedList'
import { buildStixBundle, downloadJson } from '../stix'
import {
  copyText, countryFlag, formatDuration, formatNumber, formatTimestampUTC, mitreUrl, mqlTerm, timeAgo, timestampToMs,
} from '../utils'

const PROTO_COLORS = { ssh: '#6f96ad', ftp: '#b18aa0', http: '#8fa88f', modbus: '#958bb0', mqtt: '#b59a75', telnet: '#ad8582' }
const TAG_STYLES = {
  download: 'bg-verdict-malicious/15 text-verdict-malicious',
  execution: 'bg-verdict-malicious/15 text-verdict-malicious',
  persistence: 'bg-verdict-suspicious/15 text-verdict-suspicious',
  evasion: 'bg-verdict-suspicious/15 text-verdict-suspicious',
  recon: 'bg-accent/15 text-accent-hover',
}
const PRIVATE_IP = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i
const TIMELINE_BINS = 120

function clock(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '--:--'
  const total = Math.floor(ms / 1000)
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const sec = String(total % 60).padStart(2, '0')
  return h > 0 ? `${h}:${String(m).padStart(2, '0')}:${sec}` : `${m}:${sec}`
}


export default function AttackerProfile() {
  const { ip } = useParams()
  const navigate = useNavigate()
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      setData(await fetchAttacker(ip))
      setError(null)
    } catch (err) {
      setError(err)
    }
  }, [ip])

  useEffect(() => {
    setData(null)
    setError(null)
    load()
  }, [load])

  const triage = async (ids, status) => {
    if (!ids?.length) return
    setBusy(true)
    try {
      await updateAlertsBulk(ids, status)
      await load()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  if (error && !data) {
    return (
      <div className="space-y-4 animate-fade-in">
        <BackLink />
        <div className="glass-card p-8 text-center">
          <div className="font-mono text-text-primary">{ip}</div>
          <div className="text-sm text-text-muted mt-2">
            {error.status === 404 ? 'No event or threat record for this address.' : `Unable to load profile: ${error.message}`}
          </div>
        </div>
      </div>
    )
  }
  if (!data) return <ProfileSkeleton />

  const threat = data.threat || {}
  const score = threat['protocol-score']
  const commandSessions = data.sessions.filter(s => s.commands.length > 0)
  const quietSessions = data.sessions.filter(s => s.commands.length === 0)
  const hasIocs = data.iocs.urls.length + data.iocs.domains.length + data.iocs.ips.length > 0

  return (
    <div className="space-y-5 animate-fade-in">
      <BackLink />

      <Header data={data} threat={threat} score={score} onSearch={() => navigate(`/search?q=${encodeURIComponent(`ip:${data.ip}`)}&range=all`)} />

      {error && (
        <div className="glass-card p-3 text-sm text-verdict-malicious border-verdict-malicious/20">{error.message}</div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5 items-start">
        <div className="xl:col-span-2 space-y-5 min-w-0">
          <ScoreBreakdown rows={data.score_breakdown} threat={threat} />
          <ActivityTimeline events={data.events} truncated={data.events_truncated} total={data.total_events} />

          <Section
            title="Shell sessions"
            subtitle={data.sessions.length === 0
              ? 'No SSH or Telnet activity'
              : `${data.sessions.length} session${data.sessions.length > 1 ? 's' : ''} · ${commandSessions.length} with commands`}
          >
            {commandSessions.length === 0 && quietSessions.length === 0 && (
              <p className="text-sm text-text-muted italic">This attacker never reached a shell honeypot.</p>
            )}
            <div className="space-y-3">
              {commandSessions.map((s, i) => <SessionCard key={`${s.protocol}-${s.start}`} session={s} defaultOpen={i === 0} />)}
            </div>
            {quietSessions.length > 0 && <QuietSessions sessions={quietSessions} />}
          </Section>

          <RecentEvents events={data.events} ip={data.ip} total={data.total_events} />
        </div>

        <div className="space-y-5 min-w-0">
          <NoteEditor ip={data.ip} initial={data.note} onSaved={note => setData(d => ({ ...d, note }))} />
          <AlertsPanel alerts={data.alerts} busy={busy} onTriage={triage} />
          {hasIocs && <IocPanel iocs={data.iocs} />}
          <CredentialsPanel credentials={data.credentials} />
          <OtherActivity data={data} />
        </div>
      </div>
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


function Header({ data, threat, score, onSearch }) {
  const navigate = useNavigate()
  const { send, busy: inspektorBusy } = useInspektor()
  const [inspektorReady, setInspektorReady] = useState(false)
  const [copied, setCopied] = useState(false)
  const geo = data.geo || {}
  const flag = countryFlag(geo.country_code)
  const isPublic = !PRIVATE_IP.test(data.ip)

  useEffect(() => {
    let cancelled = false
    fetchInspektorStatus().then(s => { if (!cancelled) setInspektorReady(Boolean(s?.enabled && s?.ready)) })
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

  const exportStix = () => {
    downloadJson(buildStixBundle([{ ...threat, ip: data.ip }]), `melissae-ioc_${data.ip.replace(/[^\w.-]/g, '_')}.json`)
  }

  const scoreTone = score >= 70 ? 'text-verdict-malicious' : score >= 30 ? 'text-verdict-suspicious' : 'text-verdict-benign'

  return (
    <div className="glass-card p-5 flex flex-col lg:flex-row lg:items-center gap-5">
      <div className="flex items-center gap-5 min-w-0 flex-1">
        <div className="text-center shrink-0">
          <div className={`text-4xl font-bold font-mono ${Number.isFinite(score) ? scoreTone : 'text-text-muted'}`}>
            {Number.isFinite(score) ? score : '—'}
          </div>
          <div className="text-[9px] uppercase tracking-widest text-text-muted mt-1">Threat score</div>
        </div>
        <div className="min-w-0">
          <div className="flex items-center gap-3 flex-wrap">
            <h1 className="text-xl font-semibold font-mono text-text-primary break-all">{data.ip}</h1>
            <button onClick={copyIp} className="text-[10px] text-text-muted hover:text-text-primary" title="Copy IP">
              {copied ? '✓ copied' : 'copy'}
            </button>
            {threat.verdict && <VerdictTag verdict={threat.verdict} />}
          </div>
          <div className="text-xs text-text-secondary mt-1.5 flex flex-wrap gap-x-4 gap-y-1">
            <span>
              {flag && <span className="mr-1">{flag}</span>}
              {[geo.city, geo.country].filter(Boolean).join(', ') || (isPublic ? 'Unknown location' : 'Private network')}
            </span>
            {(geo.org || geo.isp) && <span className="text-text-muted">{geo.org || geo.isp}</span>}
          </div>
          <div className="text-[11px] text-text-muted mt-1.5 flex flex-wrap gap-x-4 gap-y-1 font-mono">
            <span title={formatTimestampUTC(data.first_seen)}>first {timeAgo(data.first_seen)}</span>
            <span title={formatTimestampUTC(data.last_seen)}>last {timeAgo(data.last_seen)}</span>
            <span>{formatNumber(data.total_events)} events</span>
            {data.agents.length > 0 && <span>sensors: {data.agents.join(', ')}</span>}
          </div>
          <div className="flex flex-wrap gap-1 mt-2">
            {data.protocols.map(p => <ProtocolTag key={p} protocol={p} />)}
          </div>
        </div>
      </div>
      <div className="flex flex-wrap gap-2 lg:justify-end lg:max-w-[340px]">
        {inspektorReady && (
          <ActionButton onClick={askInspektor} disabled={inspektorBusy} primary>Ask Inspektor</ActionButton>
        )}
        <ActionButton onClick={onSearch}>All logs</ActionButton>
        <ActionButton onClick={exportStix}>STIX</ActionButton>
        {isPublic && (
          <>
            <ExternalLink href={`https://www.abuseipdb.com/check/${encodeURIComponent(data.ip)}`}>AbuseIPDB</ExternalLink>
            <ExternalLink href={`https://www.shodan.io/host/${encodeURIComponent(data.ip)}`}>Shodan</ExternalLink>
            <ExternalLink href={`https://www.virustotal.com/gui/ip-address/${encodeURIComponent(data.ip)}`}>VirusTotal</ExternalLink>
          </>
        )}
      </div>
    </div>
  )
}


function ActionButton({ children, onClick, disabled, primary }) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className={`px-3 py-1.5 rounded-lg text-[11px] font-semibold uppercase tracking-wide border transition-colors disabled:opacity-40 ${
        primary
          ? 'bg-accent/15 border-accent/30 text-accent-hover hover:bg-accent/25'
          : 'bg-surface-tertiary border-border text-text-secondary hover:text-text-primary hover:bg-surface-hover'
      }`}
    >
      {children}
    </button>
  )
}

function ExternalLink({ href, children }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="px-3 py-1.5 rounded-lg text-[11px] font-semibold border border-border text-text-muted hover:text-text-primary transition-colors"
      title="Opens a third-party site: the IP is sent to it"
    >
      {children} ↗
    </a>
  )
}


function Section({ title, subtitle, actions, children }) {
  return (
    <section className="glass-card p-5">
      <div className="flex items-start justify-between gap-3 mb-4">
        <div>
          <h3 className="section-title">{title}</h3>
          {subtitle && <p className="text-[11px] text-text-muted mt-1">{subtitle}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  )
}


function ScoreBreakdown({ rows, threat }) {
  const total = rows.reduce((sum, r) => sum + r.contribution, 0)
  const reasons = Array.isArray(threat.reasons) ? threat.reasons : []
  return (
    <Section
      title="Why this verdict"
      subtitle={rows.length > 0
        ? `Score = Σ (rule score + 5·log₂(hits)), capped at 100 · raw total ${total.toFixed(0)}`
        : 'No detection rule matched this address'}
    >
      {rows.length > 0 ? (
        <div className="space-y-2">
          {rows.map(r => (
            <div key={r.id} className="flex items-center gap-3">
              <SeverityTag severity={r.severity} />
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold text-text-primary truncate">{r.name || r.id}</div>
                <div className="text-[10px] text-text-muted font-mono">{r.id} · {formatNumber(r.count || 0)} hit{r.count > 1 ? 's' : ''} · last {timeAgo(r.last_seen)}</div>
              </div>
              <div className="w-32 h-1.5 rounded-full bg-surface-tertiary overflow-hidden shrink-0 hidden sm:block">
                <div className="h-full rounded-full bg-verdict-malicious/70" style={{ width: `${Math.min(100, (r.contribution / Math.max(total, 100)) * 100)}%` }} />
              </div>
              <span className="text-xs font-mono text-text-secondary w-12 text-right shrink-0">+{r.contribution}</span>
            </div>
          ))}
        </div>
      ) : reasons.length > 0 ? (
        <ul className="list-disc list-inside text-xs text-text-secondary space-y-1">
          {reasons.map((r, i) => <li key={i}>{r}</li>)}
        </ul>
      ) : null}
      {((threat.mitre || []).length > 0 || (threat.tags || []).length > 0) && (
        <div className="flex flex-wrap gap-1.5 mt-4 pt-4 border-t border-border/50">
          {(threat.mitre || []).map(t => (
            <a key={t} href={mitreUrl(t)} target="_blank" rel="noopener noreferrer"
              className="px-2 py-0.5 rounded-md text-[10px] font-mono font-semibold bg-verdict-malicious/10 text-verdict-malicious border border-verdict-malicious/20 hover:bg-verdict-malicious/20">
              {t}
            </a>
          ))}
          {(threat.tags || []).map(t => (
            <span key={t} className="px-2 py-0.5 rounded-md text-[10px] font-semibold bg-surface-tertiary text-text-secondary border border-border">{t}</span>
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
      subtitle={`${formatTimestampUTC(new Date(lanes.min).toISOString())} → ${formatTimestampUTC(new Date(lanes.max).toISOString())} · ${formatDuration(lanes.max - lanes.min)}${truncated ? ` · latest ${formatNumber(events.length)} of ${formatNumber(total)} events` : ''}`}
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
                    style={n ? { backgroundColor: PROTO_COLORS[l.protocol] || '#7f8ea3', opacity: 0.25 + 0.75 * (n / peak) } : undefined}
                  />
                ))}
              </div>
              <span className="w-12 text-right text-xs font-mono text-text-secondary shrink-0">{formatNumber(l.count)}</span>
            </div>
          )
        })}
      </div>
    </Section>
  )
}


function SessionCard({ session, defaultOpen }) {
  const cmds = session.commands
  const [open, setOpen] = useState(defaultOpen)
  const [playing, setPlaying] = useState(false)
  const [revealed, setRevealed] = useState(cmds.length)
  const termRef = useRef(null)
  const startMs = timestampToMs(session.start)
  const duration = timestampToMs(session.end) - startMs
  const tags = [...new Set(cmds.flatMap(c => c.tags))]

  useEffect(() => {
    if (!playing) return undefined
    if (revealed >= cmds.length) {
      setPlaying(false)
      return undefined
    }
    const prev = revealed > 0 ? timestampToMs(cmds[revealed - 1].timestamp) : startMs
    const next = timestampToMs(cmds[revealed].timestamp)
    const gap = Number.isFinite(next - prev) ? Math.min(1500, Math.max(250, (next - prev) / 8)) : 400
    const t = setTimeout(() => setRevealed(r => r + 1), revealed === 0 ? 300 : gap)
    return () => clearTimeout(t)
  }, [playing, revealed, cmds, startMs])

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
    setRevealed(cmds.length)
  }

  const host = session.agents[0] || 'honeypot'
  return (
    <div className="rounded-xl border border-border bg-surface-tertiary/40 overflow-hidden">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3">
        <button onClick={() => setOpen(o => !o)} className="text-text-muted hover:text-text-primary" aria-label={open ? 'Collapse' : 'Expand'}>
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" className={`transition-transform ${open ? 'rotate-90' : ''}`}>
            <polyline points="9 18 15 12 9 6" />
          </svg>
        </button>
        <ProtocolTag protocol={session.protocol} />
        <span className="text-xs font-mono text-text-secondary" title={formatTimestampUTC(session.start)}>
          {formatTimestampUTC(session.start)}
        </span>
        <span className="text-[11px] text-text-muted">{formatDuration(duration)}</span>
        {session.users.length > 0 && (
          <span className="text-[11px] text-text-muted" title={session.users.join(', ')}>
            as <span className="font-mono text-text-secondary">{session.users.slice(0, 3).join(', ')}</span>
            {session.users.length > 3 && ` +${session.users.length - 3}`}
          </span>
        )}
        <span className="text-[11px] text-text-muted">
          {session.failed_logins > 0 && `${session.failed_logins} failed · `}
          {session.successful_logins > 0 && <span className="text-verdict-suspicious">{session.successful_logins} successful login{session.successful_logins > 1 ? 's' : ''} · </span>}
          {cmds.length} command{cmds.length > 1 ? 's' : ''}
        </span>
        <span className="flex flex-wrap gap-1">
          {tags.map(t => <CmdTag key={t} tag={t} />)}
        </span>
        <span className="flex-1" />
        <button
          onClick={playing ? stop : replay}
          className="px-2.5 py-1 rounded-md text-[10px] font-semibold uppercase tracking-wide bg-accent/15 text-accent-hover hover:bg-accent/25"
        >
          {playing ? '■ Stop' : '▶ Replay'}
        </button>
      </div>
      {open && (
        <div ref={termRef} className="bg-[#05080b] border-t border-border px-4 py-3 font-mono text-[12px] leading-relaxed max-h-[420px] overflow-y-auto">
          {cmds.slice(0, revealed).map((c, i) => {
            const offset = timestampToMs(c.timestamp) - startMs
            return (
              <div key={i} className="flex gap-3 group">
                <span className="text-text-muted/60 shrink-0 w-16 text-right select-none whitespace-nowrap tabular-nums">+{clock(offset)}</span>
                <div className="min-w-0 flex-1">
                  <span className="text-verdict-benign select-none">{c.user || session.users[0] || 'root'}@{host}</span>
                  <span className="text-text-muted select-none">:~$ </span>
                  <span className="text-text-primary break-all whitespace-pre-wrap">{c.command}</span>
                  {c.tags.length > 0 && (
                    <span className="ml-2 inline-flex gap-1 align-middle">{c.tags.map(t => <CmdTag key={t} tag={t} />)}</span>
                  )}
                </div>
              </div>
            )
          })}
          {playing && <span className="inline-block w-2 h-4 bg-text-secondary animate-pulse align-middle ml-[4.75rem]" />}
        </div>
      )}
    </div>
  )
}

function CmdTag({ tag }) {
  return (
    <span className={`px-1.5 py-px rounded text-[9px] font-bold uppercase tracking-wider ${TAG_STYLES[tag] || 'bg-surface-tertiary text-text-muted'}`}>
      {tag}
    </span>
  )
}


function QuietSessions({ sessions }) {
  const [open, setOpen] = useState(false)
  const failed = sessions.reduce((n, s) => n + s.failed_logins, 0)
  const ok = sessions.reduce((n, s) => n + s.successful_logins, 0)
  return (
    <div className="mt-3">
      <button onClick={() => setOpen(o => !o)} className="text-[11px] text-text-muted hover:text-text-primary">
        {open ? '▾' : '▸'} {sessions.length} session{sessions.length > 1 ? 's' : ''} without commands ({failed} failed, {ok} successful logins)
      </button>
      {open && (
        <div className="mt-2 divide-y divide-border/40 text-[11px]">
          {sessions.map(s => (
            <div key={`${s.protocol}-${s.start}`} className="flex flex-wrap items-center gap-3 py-1.5">
              <ProtocolTag protocol={s.protocol} />
              <span className="font-mono text-text-secondary">{formatTimestampUTC(s.start)}</span>
              <span className="text-text-muted">{formatDuration(timestampToMs(s.end) - timestampToMs(s.start))}</span>
              <span className="text-text-muted">{s.failed_logins} failed · {s.successful_logins} ok</span>
              {s.users.length > 0 && <span className="font-mono text-text-muted truncate max-w-[240px]">{s.users.join(', ')}</span>}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}


function RecentEvents({ events, ip, total }) {
  const latest = useMemo(() => [...events].reverse().slice(0, 100), [events])
  return (
    <Section
      title="Latest events"
      subtitle={`${Math.min(100, latest.length)} most recent of ${formatNumber(total)}`}
      actions={
        <Link to={`/search?q=${encodeURIComponent(`ip:${ip}`)}&range=all`} className="text-[11px] font-semibold text-accent hover:text-accent-hover">
          Open in Search →
        </Link>
      }
    >
      <div className="overflow-x-auto max-h-[360px] overflow-y-auto -mx-5">
        <table className="w-full text-xs">
          <tbody>
            {latest.map((e, i) => (
              <tr key={i} className="border-b border-border/30">
                <td className="px-5 py-1.5 font-mono text-text-muted whitespace-nowrap">{formatTimestampUTC(e.timestamp).replace(' UTC', '')}</td>
                <td className="px-2 py-1.5"><ProtocolTag protocol={e.protocol} /></td>
                <td className="px-2 py-1.5 font-mono text-text-muted whitespace-nowrap">{e.agent_id || ''}</td>
                <td className="px-2 py-1.5 font-mono text-text-secondary whitespace-nowrap">{e.user || ''}</td>
                <td className="px-2 py-1.5 pr-5 text-text-primary break-all">
                  {e.action}
                  {e.path && <span className="text-text-muted"> {e.path}</span>}
                  {e.cve && <span className="ml-1.5 text-verdict-malicious font-semibold">{e.cve}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  )
}


function NoteEditor({ ip, initial, onSaved }) {
  const [text, setText] = useState(initial?.text || '')
  const [saved, setSaved] = useState(initial || { text: '', updated_at: null })
  const [state, setState] = useState('idle')
  const dirty = text.trim() !== (saved.text || '')

  useEffect(() => {
    setText(initial?.text || '')
    setSaved(initial || { text: '', updated_at: null })
  }, [ip]) // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    setState('saving')
    try {
      const note = await saveNote(ip, text)
      setSaved(note)
      setText(note.text)
      onSaved?.(note)
      setState('idle')
    } catch (err) {
      setState(err.message)
    }
  }

  return (
    <Section title="Analyst note" subtitle="Shared with the team and read by Inspektor">
      <textarea
        value={text}
        onChange={e => setText(e.target.value)}
        onKeyDown={e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && dirty) save() }}
        maxLength={4000}
        rows={4}
        placeholder="e.g. Known Shodan crawler, ignore · Escalated to SOC ticket #123"
        className="w-full bg-surface-tertiary border border-border rounded-lg px-3 py-2 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent/50 resize-y"
      />
      <div className="flex items-center justify-between mt-2 gap-3">
        <span className="text-[10px] text-text-muted">
          {state !== 'idle' && state !== 'saving'
            ? <span className="text-verdict-malicious">{state}</span>
            : saved.updated_at ? `Saved ${timeAgo(saved.updated_at)}` : 'Ctrl+Enter to save'}
        </span>
        <button
          onClick={save}
          disabled={!dirty || state === 'saving'}
          className="px-3 py-1.5 rounded-lg text-[11px] font-semibold bg-accent/15 text-accent-hover hover:bg-accent/25 disabled:opacity-40"
        >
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
          {newIds.length > 0 && <TriageButton tone="ack" disabled={busy} onClick={() => onTriage(newIds, 'acknowledged')}>Ack all</TriageButton>}
          <TriageButton tone="resolve" disabled={busy} onClick={() => onTriage(activeIds, 'resolved')}>Resolve all</TriageButton>
        </div>
      )}
    >
      <div className="space-y-3.5">
        {alerts.map(a => {
          const status = a.new_ids.length ? 'new' : a.active_ids.length ? 'acknowledged' : 'resolved'
          return (
            <div key={a.rule_id} className="space-y-1.5">
              <div className="flex items-start gap-2">
                <SeverityTag severity={a.severity} />
                <div className="text-xs font-semibold text-text-primary min-w-0 flex-1" title={a.rule_id}>{a.rule_name}</div>
              </div>
              <div className="flex items-center gap-2 pl-0.5">
                <AlertStatusTag status={status} />
                <span className="text-[10px] text-text-muted font-mono flex-1 min-w-0 truncate">×{a.count} · last {timeAgo(a.last_seen)}</span>
                {a.new_ids.length > 0 && <TriageButton tone="ack" disabled={busy} onClick={() => onTriage(a.new_ids, 'acknowledged')}>Ack</TriageButton>}
                {a.active_ids.length > 0
                  ? <TriageButton tone="resolve" disabled={busy} onClick={() => onTriage(a.active_ids, 'resolved')}>Resolve</TriageButton>
                  : <TriageButton disabled={busy} onClick={() => onTriage(a.resolved_ids, 'new')}>Reopen</TriageButton>}
              </div>
            </div>
          )
        })}
      </div>
    </Section>
  )
}

function TriageButton({ tone, children, ...props }) {
  const cls = tone === 'ack'
    ? 'bg-verdict-suspicious/15 text-verdict-suspicious hover:bg-verdict-suspicious/25'
    : tone === 'resolve'
      ? 'bg-verdict-benign/15 text-verdict-benign hover:bg-verdict-benign/25'
      : 'bg-surface-tertiary text-text-secondary hover:bg-surface-hover'
  return (
    <button {...props} className={`px-2 py-1 text-[10px] font-semibold uppercase rounded shrink-0 disabled:opacity-50 transition-colors ${cls}`}>
      {children}
    </button>
  )
}


function IocPanel({ iocs }) {
  const [copied, setCopied] = useState('')
  const copy = async (key, value) => {
    if (await copyText(value)) {
      setCopied(key)
      setTimeout(() => setCopied(''), 1200)
    }
  }
  const all = [...iocs.urls, ...iocs.domains, ...iocs.ips].map(i => i.value)
  const groups = [['URLs', iocs.urls], ['Domains', iocs.domains], ['IPs', iocs.ips]].filter(([, l]) => l.length > 0)
  return (
    <Section
      title="Indicators extracted"
      subtitle="From commands typed in the honeypot shells (defanged when copied)"
      actions={
        <button onClick={() => copy('__all', all.map(defang).join('\n'))} className="text-[11px] font-semibold text-accent hover:text-accent-hover whitespace-nowrap">
          {copied === '__all' ? '✓ Copied' : 'Copy all'}
        </button>
      }
    >
      <div className="space-y-3">
        {groups.map(([label, list]) => (
          <div key={label}>
            <div className="text-[10px] uppercase tracking-widest text-text-muted mb-1">{label}</div>
            <div className="space-y-1">
              {list.map(i => (
                <div key={i.value} className="flex items-center gap-2">
                  <code className="flex-1 min-w-0 text-[11px] font-mono text-verdict-malicious break-all">{defang(i.value)}</code>
                  {i.count > 1 && <span className="text-[10px] text-text-muted font-mono">×{i.count}</span>}
                  <button onClick={() => copy(i.value, defang(i.value))} className="text-[10px] text-text-muted hover:text-text-primary shrink-0">
                    {copied === i.value ? '✓' : 'copy'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Section>
  )
}

function defang(value) {
  return String(value).replace(/^http/i, 'hxxp').replace(/\./g, '[.]')
}


function CredentialsPanel({ credentials }) {
  if (!credentials?.length) return null
  return (
    <Section title="Credentials tried" subtitle={`${credentials.length} account${credentials.length > 1 ? 's' : ''}`}>
      <div className="max-h-[260px] overflow-y-auto divide-y divide-border/40">
        {credentials.map(c => (
          <div key={`${c.protocol}-${c.user}`} className="flex items-center gap-2 py-1.5 text-xs">
            <ProtocolTag protocol={c.protocol} />
            <span className="flex-1 min-w-0 font-mono text-text-primary truncate">{c.user}</span>
            <span className="font-mono text-text-muted">×{c.attempts}</span>
            {c.success
              ? <span className="text-[10px] font-bold text-verdict-suspicious uppercase">accepted</span>
              : <span className="text-[10px] text-text-muted uppercase">failed</span>}
          </div>
        ))}
      </div>
    </Section>
  )
}


function OtherActivity({ data }) {
  const navigate = useNavigate()
  const ip = data.ip
  const go = q => navigate(`/search?q=${encodeURIComponent(`ip:${ip} AND ${q}`)}&range=all`)
  const blocks = []
  if (data.http.paths.length) {
    blocks.push(
      <div key="paths">
        <div className="text-[10px] uppercase tracking-widest text-text-muted mb-1">HTTP paths</div>
        <RankedList items={data.http.paths} accent="#8fa88f" onSelect={r => go(mqlTerm('path', r.value))} />
      </div>,
    )
  }
  if (data.http.user_agents.length) {
    blocks.push(
      <div key="ua">
        <div className="text-[10px] uppercase tracking-widest text-text-muted mb-1">User agents</div>
        <RankedList items={data.http.user_agents} accent="#8fa88f" onSelect={r => go(mqlTerm('user-agent', r.value))} />
      </div>,
    )
  }
  if (data.ftp_files.length) {
    blocks.push(
      <div key="ftp">
        <div className="text-[10px] uppercase tracking-widest text-text-muted mb-1">FTP file operations</div>
        <RankedList items={data.ftp_files} accent="#b18aa0" />
      </div>,
    )
  }
  if (data.mqtt.length) {
    blocks.push(
      <div key="mqtt">
        <div className="text-[10px] uppercase tracking-widest text-text-muted mb-1">MQTT</div>
        <RankedList items={data.mqtt} accent="#b59a75" />
      </div>,
    )
  }
  if (data.modbus_writes > 0) {
    blocks.push(
      <button key="modbus" onClick={() => go('protocol:modbus AND action:write')} className="text-xs text-verdict-suspicious hover:underline">
        {formatNumber(data.modbus_writes)} Modbus write request{data.modbus_writes > 1 ? 's' : ''} →
      </button>,
    )
  }
  if (blocks.length === 0) return null
  return <Section title="Other activity"><div className="space-y-4">{blocks}</div></Section>
}


function ProfileSkeleton() {
  return (
    <div className="space-y-5 animate-fade-in">
      <div className="skeleton h-4 w-24" />
      <div className="skeleton h-32 rounded-xl" />
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 space-y-5">
          <div className="skeleton h-48 rounded-xl" />
          <div className="skeleton h-72 rounded-xl" />
        </div>
        <div className="space-y-5">
          <div className="skeleton h-40 rounded-xl" />
          <div className="skeleton h-56 rounded-xl" />
        </div>
      </div>
    </div>
  )
}
