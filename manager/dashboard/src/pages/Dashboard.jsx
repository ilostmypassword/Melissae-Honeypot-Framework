import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  fetchLogs, fetchLogStats, fetchLogTimeline, fetchAgents, fetchAlerts, fetchAlertCounts, fetchTrends,
} from '../api'
import StatCard from '../components/StatCard'
import { SeverityTag } from '../components/Tags'
import IpLink from '../components/IpLink'
import {
  DailyChart, ProtocolChart, ActivityChart, Heatmap, AgentBarChart, ProtocolTimelineChart,
} from '../components/charts'
import AgentTopology from '../components/AgentTopology'
import { useScope } from '../context/ScopeContext'
import { formatNumber } from '../utils'
import { buildGroups } from './Alerts'

const REFRESH_INTERVAL = 30_000
const INTRUSION_QUERY = '(protocol:ssh OR protocol:ftp OR protocol:telnet) AND (action:successful OR action:accepted OR action:"session opened")'


export default function Dashboard() {
  const { agent, range, params, setScope } = useScope()
  const [stats, setStats] = useState(null)
  const [timeline, setTimeline] = useState([])
  const [trends, setTrends] = useState(null)
  const [recentLogs, setRecentLogs] = useState([])
  const [agents, setAgents] = useState([])
  const [recentAlerts, setRecentAlerts] = useState([])
  const [alertCounts, setAlertCounts] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [lastRefresh, setLastRefresh] = useState(null)
  const [secondsAgo, setSecondsAgo] = useState(0)
  const navigate = useNavigate()
  const alertsListRef = useRef(null)
  const [maxVisibleAlerts, setMaxVisibleAlerts] = useState(3)

  const loadData = useCallback(async (showLoading = false) => {
    if (showLoading) setLoading(true)
    try {
      const [statsData, timelineData, trendData, logsData, agentsData, alertsData, countsData] = await Promise.all([
        fetchLogStats(params),
        fetchLogTimeline(params).catch(() => []),
        fetchTrends(params).catch(() => null),
        fetchLogs({ agent_id: params.agent_id, limit: 200 }).catch(() => []),
        fetchAgents().catch(() => []),
        fetchAlerts({ ...params, status: 'new', limit: 200 }).catch(() => []),
        fetchAlertCounts({ ...params, status: 'new,acknowledged' }).catch(() => null),
      ])
      setStats(statsData)
      setTimeline(timelineData)
      setTrends(trendData)
      setRecentLogs(Array.isArray(logsData) ? logsData : [])
      setAgents(Array.isArray(agentsData) ? agentsData : [])
      setRecentAlerts(Array.isArray(alertsData) ? alertsData : [])
      setAlertCounts(countsData)
      setLastRefresh(Date.now())
      setError(null)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [params])

  useEffect(() => {
    loadData(true)
    const t = setInterval(() => loadData(false), REFRESH_INTERVAL)
    return () => clearInterval(t)
  }, [loadData])

  useEffect(() => {
    const t = setInterval(() => {
      if (lastRefresh) setSecondsAgo(Math.floor((Date.now() - lastRefresh) / 1000))
    }, 1000)
    return () => clearInterval(t)
  }, [lastRefresh])

  const recentAlertGroups = useMemo(() => buildGroups(recentAlerts), [recentAlerts])

  useEffect(() => {
    const el = alertsListRef.current
    if (!el) return
    const compute = () => setMaxVisibleAlerts(Math.min(7, Math.max(1, Math.floor(el.clientHeight / 36))))
    compute()
    const ro = new ResizeObserver(compute)
    ro.observe(el)
    return () => ro.disconnect()
  }, [recentAlertGroups.length])

  const agentIds = useMemo(() => [...new Set(agents.map(a => a.agent_id).filter(Boolean))].sort(), [agents])

  const goSearch = term => navigate(`/search?q=${encodeURIComponent(term)}`)

  if (loading && !stats) return <LoadingState />
  if (error && !stats) return <ErrorState message={error} />

  const s = stats || { totalLogs: 0, uniqueIPs: 0, protocols: {}, cveLogs: 0 }
  const intrusions = (s.successSSH || 0) + (s.successFTP || 0) + (s.successTelnet || 0)
  const activeAlerts = (alertCounts?.new || 0) + (alertCounts?.acknowledged || 0)
  const healthyAgents = agents.filter(a => a.status === 'healthy').length
  const monitoredAgents = agents.filter(a => a.status !== 'pending' && a.status !== 'enrolled').length
  const showTrends = range === 'all' || range === '24h'

  return (
    <div className="space-y-6 animate-fade-in">

      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <h1 className="text-xl font-semibold text-text-primary tracking-tight">Overview</h1>
        <div className="flex items-center gap-3">
          <span className="text-[10px] text-text-muted font-mono tracking-wide">
            {formatNumber(s.totalLogs)} events in scope
          </span>
          <span className="text-[10px] text-text-muted flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-verdict-benign rounded-full animate-pulse-slow" />
            {secondsAgo < 5 ? 'Just now' : `${secondsAgo}s ago`}
          </span>
        </div>
      </div>


      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <StatCard value={s.totalLogs} label="Events" trend={showTrends ? trends?.events : null}
          onClick={() => navigate('/search')} />
        <StatCard value={s.uniqueIPs} label="Attackers" trend={showTrends ? trends?.attackers : null}
          onClick={() => navigate('/attackers')} />
        <StatCard value={activeAlerts} label="Active alerts" variant={activeAlerts > 0 ? 'alert' : 'default'}
          onClick={() => navigate('/alerts')} />
        <StatCard value={intrusions} label="Intrusions" trend={showTrends ? trends?.logins : null}
          variant={intrusions > 0 ? 'warning' : 'default'} onClick={() => goSearch(INTRUSION_QUERY)} />
        <StatCard value={s.cveLogs} label="CVE exploits" variant={s.cveLogs > 0 ? 'alert' : 'default'}
          onClick={() => goSearch('cve:CVE')} />
        <StatCard value={`${healthyAgents}/${monitoredAgents}`} label="Sensors healthy"
          variant={monitoredAgents > 0 && healthyAgents < monitoredAgents ? 'warning' : 'default'}
          onClick={() => navigate('/agents')} />
      </div>


      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 lg:items-stretch lg:h-[340px]">
        <div className="relative lg:min-h-0">
          <div className="glass-card p-4 flex flex-col lg:absolute lg:inset-0 overflow-hidden">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-verdict-malicious opacity-60" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-verdict-malicious" />
                </span>
                <span className="text-xs font-bold uppercase tracking-widest text-text-secondary">New alerts</span>
              </div>
              <Link to="/alerts" className="text-[11px] font-semibold text-accent hover:text-accent-hover transition-colors">
                Triage →
              </Link>
            </div>
            {recentAlertGroups.length > 0 ? (
              <div ref={alertsListRef} className="flex flex-col divide-y divide-border/40 flex-1 overflow-hidden">
                {recentAlertGroups.slice(0, maxVisibleAlerts).map(g => (
                  <div key={g.key} className="flex items-center gap-2 py-2 min-w-0">
                    <SeverityTag severity={g.severity} />
                    <Link
                      to={`/alerts?rule_id=${encodeURIComponent(g.rule_id || '')}`}
                      className="text-xs font-semibold text-text-primary truncate flex-1 min-w-0 hover:text-accent-hover"
                    >
                      {g.rule_name || g.rule_id}
                    </Link>
                    {g.ip && <IpLink ip={g.ip} className="text-[10px]" />}
                    {g.ids.length > 1 && (
                      <span className="text-[10px] font-mono text-text-muted shrink-0 px-1.5 py-0.5 rounded bg-surface-tertiary border border-border">
                        ×{g.ids.length}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="flex-1 flex flex-col items-center justify-center text-center py-6">
                <div className="text-2xl mb-2 opacity-40">✓</div>
                <div className="text-xs text-text-muted">No new alerts</div>
              </div>
            )}
          </div>
        </div>
        <div className="lg:col-span-2 lg:h-full">
          <AgentTopology
            agents={agents}
            logs={recentLogs}
            onModuleClick={(protocol, agentId) => {
              setScope({ agent: agentId })
              goSearch(`protocol:${protocol}`)
            }}
          />
        </div>
      </div>


      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 glass-card p-5">
          <h3 className="section-title mb-4">Daily activity</h3>
          <div className="h-[240px]">
            <DailyChart logs={timeline} onDayClick={d => goSearch(`date:${d}`)} />
          </div>
        </div>
        <div className="glass-card p-5">
          <h3 className="section-title mb-4">Protocols</h3>
          <div className="max-w-[220px] mx-auto">
            <ProtocolChart logs={timeline} onClick={p => goSearch(`protocol:${p}`)} />
          </div>
        </div>
      </div>

      <div className="glass-card p-5">
        <h3 className="section-title mb-4">Protocol timeline</h3>
        <div className="h-[220px]">
          <ProtocolTimelineChart logs={timeline} />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="glass-card p-5">
          <h3 className="section-title mb-4">Hourly distribution (UTC)</h3>
          <div className="h-[220px]">
            <ActivityChart logs={timeline} onHourClick={h => goSearch(`hour:${h}`)} />
          </div>
        </div>
        <div className="glass-card p-5">
          <h3 className="section-title mb-4">Day × hour heatmap</h3>
          <Heatmap logs={timeline} />
        </div>
      </div>

      {!agent && agentIds.length > 1 && (
        <div className="glass-card p-5">
          <h3 className="section-title mb-4">Events per sensor</h3>
          <div className="h-[220px]">
            <AgentBarChart logs={timeline} agentIds={agentIds} onAgentClick={id => setScope({ agent: id })} />
          </div>
        </div>
      )}
    </div>
  )
}


function LoadingState() {
  return (
    <div className="space-y-6 animate-fade-in">
      <div className="skeleton h-7 w-32" />
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {Array.from({ length: 6 }, (_, i) => <div key={i} className="skeleton h-24 rounded-xl" />)}
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="skeleton h-72 rounded-xl" />
        <div className="lg:col-span-2 skeleton h-72 rounded-xl" />
      </div>
    </div>
  )
}


function ErrorState({ message }) {
  return (
    <div className="glass-card text-verdict-malicious p-6 text-center border-verdict-malicious/20 animate-fade-in">
      <div className="font-medium">Unable to load data</div>
      <div className="text-sm mt-1 opacity-60">{message}</div>
    </div>
  )
}
