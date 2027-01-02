import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  fetchLogs, fetchLogStats, fetchLogTimeline, fetchAlertAttackers, fetchCampaigns, fetchTrends,
} from '../api'
import StatCard from '../components/StatCard'
import PageTabs from '../components/PageTabs'
import { SeverityTag } from '../components/Tags'
import {
  DailyChart, ProtocolChart, ActivityChart, Heatmap, SensorBarChart, ProtocolTimelineChart,
} from '../components/charts'
import SensorTopology from '../components/SensorTopology'
import { useScope } from '../context/ScopeContext'
import { useFleet } from '../context/FleetContext'
import { useLatestRequest } from '../hooks'
import LoadError from '../components/LoadError'
import UpdatedAgo from '../components/UpdatedAgo'
import { every, formatNumber } from '../utils'

const REFRESH_INTERVAL = 30_000
const NO_ROWS = []
const INTRUSION_QUERY = '(protocol:ssh OR protocol:ftp OR protocol:telnet OR protocol:mysql) AND action:successful AND NOT kind:command'


export default function Dashboard() {
  const { sensor, range, params, setScope } = useScope()
  const [stats, setStats] = useState(null)
  const [timelineData, setTimeline] = useState(null)
  const [trends, setTrends] = useState(null)
  const [recentLogs, setRecentLogs] = useState(null)
  const sensors = useFleet()
  const [newAlerts, setNewAlerts] = useState(null)
  const [campaigns, setCampaigns] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [missing, setMissing] = useState([])
  const [lastRefresh, setLastRefresh] = useState(null)
  const shownScope = useRef(null)
  const startRequest = useLatestRequest()
  const navigate = useNavigate()

  const loadData = useCallback(async (showLoading = false) => {
    const isCurrent = startRequest()
    if (showLoading) setLoading(true)
    const failed = []
    const optional = (name, request) => request.catch(() => { failed.push(name); return null })
    try {
      const [statsData, timelineData, trendData, logsData, alertsData, campaignData] = await Promise.all([
        fetchLogStats(params),
        optional('activity charts', fetchLogTimeline(params)),
        optional('trends', fetchTrends(params)),
        optional('live sensor activity', fetchLogs({ sensor_id: params.sensor_id, limit: 200 })),
        optional('new alerts', fetchAlertAttackers({ ...params, status: 'new', limit: 50 })),
        optional('campaigns', fetchCampaigns(params)),
      ])
      if (!isCurrent()) return
      // After a partial failure a panel keeps its last data, unless it was for another scope
      const keep = shownScope.current === params ? previous => previous : () => null
      shownScope.current = params
      setStats(statsData)
      setTimeline(timelineData || keep)
      setTrends(trendData || keep)
      setRecentLogs(Array.isArray(logsData) ? logsData : keep)
      setNewAlerts(Array.isArray(alertsData?.attackers) ? alertsData : keep)
      setCampaigns(campaignData || keep)
      setMissing(failed)
      setLastRefresh(Date.now())
      setError(null)
    } catch (err) {
      if (!isCurrent()) return
      if (shownScope.current !== params) setStats(null)
      setError(err.message)
    } finally {
      if (isCurrent()) setLoading(false)
    }
  }, [params, startRequest])

  useEffect(() => {
    loadData(true)
    return every(() => loadData(false), REFRESH_INTERVAL)
  }, [loadData])

  const timeline = timelineData || NO_ROWS
  const alertAttackers = newAlerts?.attackers || NO_ROWS
  const hiddenAttackers = Math.max(0, (newAlerts?.total || 0) - alertAttackers.length)

  const sensorIds = useMemo(() => [...new Set(sensors.map(a => a.sensor_id).filter(Boolean))].sort(), [sensors])

  const goSearch = term => navigate(`/search?q=${encodeURIComponent(term)}`)

  if (loading && !stats) return <LoadingState />
  if (error && !stats) return <LoadError message={error} onRetry={() => loadData(true)} />

  const s = stats || { totalLogs: 0, uniqueIPs: 0, protocols: {}, cveLogs: 0 }
  const intrusions = (s.successSSH || 0) + (s.successFTP || 0) + (s.successTelnet || 0) + (s.successMySQL || 0)
  const campaignList = Array.isArray(campaigns?.campaigns) ? campaigns.campaigns : []
  const campaignCount = campaigns ? campaigns.total ?? campaignList.length : '—'
  const advancedCampaigns = campaignList.filter(c => c.stage === 'payload' || c.stage === 'execution').length
  const healthySensors = sensors.filter(a => a.status === 'healthy').length
  const monitoredSensors = sensors.filter(a => a.status !== 'pending' && a.status !== 'enrolled').length
  const showTrends = range === 'all' || range === '24h'

  return (
    <div className="space-y-6 animate-fade-in">

      <PageTabs title="Overview" meta={<UpdatedAgo at={lastRefresh} />} />

      {error ? <LoadError stale message={error} onRetry={() => loadData(true)} /> : missing.length > 0 && (
        <LoadError text={`Could not refresh: ${missing.join(', ')}. These panels are empty or out of date.`} onRetry={() => loadData(true)} />
      )}


      <div aria-busy={loading} className={`space-y-6 transition-opacity ${loading ? 'opacity-60' : ''}`}>
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <StatCard value={s.totalLogs} label="Events" trend={showTrends ? trends?.events : null}
          onClick={() => navigate('/search')} />
        <StatCard value={s.uniqueIPs} label="Attackers" trend={showTrends ? trends?.attackers : null}
          onClick={() => navigate('/attackers')} />
        <StatCard value={campaignCount} label="Campaigns" variant={advancedCampaigns > 0 ? 'alert' : 'default'}
          onClick={() => navigate('/campaigns')} />
        <StatCard value={intrusions} label="Intrusions" trend={showTrends ? trends?.logins : null}
          variant={intrusions > 0 ? 'warning' : 'default'} onClick={() => goSearch(INTRUSION_QUERY)} />
        <StatCard value={s.cveLogs} label="CVE exploits" variant={s.cveLogs > 0 ? 'alert' : 'default'}
          onClick={() => goSearch('cve:CVE')} />
        <StatCard value={`${healthySensors}/${monitoredSensors}`} label="Sensors healthy"
          variant={monitoredSensors > 0 && healthySensors < monitoredSensors ? 'warning' : 'default'}
          onClick={() => navigate('/sensors')} />
      </div>


      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 lg:items-stretch lg:h-[340px]">
        <div className="relative lg:min-h-0">
          <div className="glass-card p-4 flex flex-col h-[360px] lg:h-auto lg:absolute lg:inset-0 overflow-hidden">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-verdict-malicious opacity-60" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-verdict-malicious" />
                </span>
                <span className="text-xs font-medium text-text-secondary">New alerts</span>
              </div>
              <Link to="/alerts" className="text-[11px] font-semibold text-accent hover:text-accent-hover transition-colors">
                Triage →
              </Link>
            </div>
            {alertAttackers.length > 0 ? (
              <>
                <div className="panel-scroll flex-1 min-h-0 -mr-3 pr-1 divide-y divide-border/40">
                  {alertAttackers.map(a => (
                    <Link
                      key={a.ip || '_'}
                      to={`/alerts?status=new${a.ip ? `&ip=${encodeURIComponent(a.ip)}` : ''}`}
                      title={`${a.rule_name}\n${formatNumber(a.count)} new alert${a.count > 1 ? 's' : ''} from ${a.ip || 'an unknown source'}: open in the queue`}
                      className="group flex items-center gap-2 py-2 min-w-0"
                    >
                      <span className="w-[62px] shrink-0"><SeverityTag severity={a.severity} /></span>
                      <span className="font-mono text-xs text-text-primary truncate shrink-0 max-w-[45%] group-hover:text-accent-hover">
                        {a.ip || 'Unknown source'}
                      </span>
                      <span className="text-xs text-text-secondary truncate flex-1 min-w-0">{a.rule_name}</span>
                      {(a.rules > 1 || a.count > 1) && (
                        <span className="text-[10px] text-text-muted tabular-nums shrink-0 px-1.5 py-0.5 rounded bg-surface-tertiary border border-border">
                          {a.rules > 1 ? `+${a.rules - 1} rule${a.rules > 2 ? 's' : ''}` : `×${formatNumber(a.count)}`}
                        </span>
                      )}
                    </Link>
                  ))}
                </div>
                {hiddenAttackers > 0 && (
                  <Link to="/alerts?status=new" className="pt-2 border-t border-border/40 text-[11px] text-text-muted hover:text-accent-hover">
                    {formatNumber(alertAttackers.length)} of {formatNumber(newAlerts.total)} attackers listed here, all of them in the queue
                  </Link>
                )}
              </>
            ) : (
              <div className="flex-1 flex flex-col items-center justify-center text-center py-6">
                {newAlerts && <div className="text-2xl mb-2 opacity-40">✓</div>}
                <div className="text-xs text-text-muted">{newAlerts ? 'No new alerts' : 'Alerts could not be loaded'}</div>
              </div>
            )}
          </div>
        </div>
        <div className="lg:col-span-2 lg:h-full">
          <SensorTopology
            sensors={sensors}
            logs={recentLogs || NO_ROWS}
            resetKey={sensor}
            onModuleClick={(protocol, sensorId) => navigate(
              `/search?q=${encodeURIComponent(`protocol:${protocol}`)}&sensor=${encodeURIComponent(sensorId)}`,
            )}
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

      {!sensor && sensorIds.length > 1 && (
        <div className="glass-card p-5">
          <h3 className="section-title mb-4">Events per sensor</h3>
          <div className="h-[220px]">
            <SensorBarChart logs={timeline} sensorIds={sensorIds} onSensorClick={id => setScope({ sensor: id })} />
          </div>
        </div>
      )}
      </div>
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
