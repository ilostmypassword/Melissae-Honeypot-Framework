import { useState, useEffect } from 'react'
import { Link } from 'react-router-dom'
import { fetchSensors } from '../api'
import { diskState, every, formatTimestampUTC, parseTimestampValue } from '../utils'
import { useLatestRequest } from '../hooks'
import LoadError from '../components/LoadError'
import PageTabs from '../components/PageTabs'
import UpdatedAgo from '../components/UpdatedAgo'

const REFRESH_INTERVAL = 15_000

const statusColors = {
  healthy: 'bg-verdict-benign',
  degraded: 'bg-verdict-suspicious',
  unreachable: 'bg-verdict-malicious',
  pending: 'bg-accent',
  enrolled: 'bg-accent',
}

function formatTime(val) {
  if (!val || val === 'never') return '—'
  const parsed = parseTimestampValue(val)
  return parsed ? formatTimestampUTC(parsed.toISOString()) : val
}


export default function Sensors() {
  const [sensors, setSensors] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [lastRefresh, setLastRefresh] = useState(null)
  const startRequest = useLatestRequest()

  const load = async (showLoader = false) => {
    const isCurrent = startRequest()
    if (showLoader) setLoading(true)
    try {
      const data = await fetchSensors()
      if (!isCurrent()) return
      if (!Array.isArray(data)) throw new Error('Unexpected answer from the API')
      setSensors(data)
      setLastRefresh(Date.now())
      setError(null)
    } catch (err) {
      if (isCurrent()) setError(err.message)
    } finally {
      if (isCurrent()) setLoading(false)
    }
  }

  useEffect(() => {
    load(true)
    return every(() => load(false), REFRESH_INTERVAL)
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  if (loading) {
    return (
      <div className="space-y-6 animate-fade-in">
        <div className="skeleton h-7 w-32" />
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {Array.from({ length: 3 }, (_, i) => (
            <div key={i} className="skeleton h-52 rounded-xl" />
          ))}
        </div>
      </div>
    )
  }

  if (error && !lastRefresh) {
    return <LoadError title="Unable to load sensors" message={error} onRetry={() => load(true)} />
  }

  const healthy = sensors.filter(a => a.status === 'healthy').length
  const total = sensors.length

  const reachableSensors = sensors.filter(a => a.status !== 'unreachable')
  const allModules = reachableSensors.flatMap(a => Array.isArray(a.last_health?.modules) ? a.last_health.modules : [])
  const modulesRunning = allModules.filter(m => m.status === 'running').length
  const modulesTotal = allModules.length

  return (
    <div className="space-y-6 animate-fade-in">
      <PageTabs
        title="Sensors"
        meta={
          <>
            {total} registered · {healthy} healthy
            {modulesTotal > 0 && <> · {modulesRunning}/{modulesTotal} modules running</>}
            {' · '}<UpdatedAgo at={lastRefresh} />
          </>
        }
      />

      {error && <LoadError stale message={error} onRetry={() => load(false)} />}

      {sensors.length === 0 ? (
        <div className="glass-card p-12 text-center">
          <div className="text-3xl mb-3 opacity-30">⬡</div>
          <p className="text-text-secondary">No sensor registered yet</p>
          <p className="text-sm text-text-muted mt-1">
            Use <code className="text-accent">melissae-manager.sh enroll</code> to add a sensor
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {sensors.map(sensor => (
            <SensorCard key={sensor.sensor_id} sensor={sensor} />
          ))}
        </div>
      )}
    </div>
  )
}

function SensorCard({ sensor }) {
  const status = sensor.status || 'unknown'
  const dotColor = statusColors[status] || 'bg-gray-500'
  const isUnreachable = status === 'unreachable'
  const awaitsFirstContact = status === 'enrolled' || status === 'pending'

  const health = sensor.last_health || {}
  const modules = Array.isArray(health.modules) ? health.modules : []
  const uptime = health.uptime_seconds
  const version = health.version
  const pending = health.buffer?.pending_logs
  const oldestPending = health.buffer?.oldest_pending
  const egress = health.egress_firewall?.state
  const disk = diskState(health.disk)
  const guard = health.storage_guard
  const lastPush = health.last_push || sensor.last_push

  const eventsUrl = `/search?q=&sensor=${encodeURIComponent(sensor.sensor_id)}&range=24h`

  const running = modules.filter(m => m.status === 'running')
  const stopped = modules.filter(m => m.status !== 'running')

  return (
    <div className={`glass-card-hover p-5 flex flex-col gap-4 ${isUnreachable ? 'opacity-60' : ''}`}>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className={`w-2 h-2 rounded-full shrink-0 ${dotColor}`} />
          <span className="font-semibold text-sm text-text-primary truncate" title={sensor.sensor_id}>{sensor.sensor_id}</span>
        </div>
        <span className={`text-[11px] font-medium px-2 py-0.5 rounded-full border ${
          status === 'healthy'    ? 'border-verdict-benign/25 bg-verdict-benign/10 text-verdict-benign' :
          status === 'degraded'   ? 'border-verdict-suspicious/25 bg-verdict-suspicious/10 text-verdict-suspicious' :
          status === 'unreachable'? 'border-verdict-malicious/25 bg-verdict-malicious/10 text-verdict-malicious' :
          'border-gray-500/30 bg-gray-500/10 text-gray-400'
        }`}>
          {status.charAt(0).toUpperCase() + status.slice(1)}
        </span>
      </div>


      {isUnreachable && (
        <div className="flex items-center gap-2 text-[10px] text-verdict-malicious/80 bg-verdict-malicious/5 border border-verdict-malicious/15 rounded-lg px-3 py-2">
          <span className="shrink-0">⚠</span>
          <span>Sensor unreachable — data below is from last known check</span>
        </div>
      )}


      <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
        <InfoCell label="Host" value={sensor.host || '—'} />
        {version && <InfoCell label="Version" value={version} />}
        <InfoCell label="Last check" value={formatTime(sensor.last_check)} />
        <InfoCell label="Last push" value={formatTime(lastPush)} />
        {sensor.registered_at && <InfoCell label="Registered" value={formatTime(sensor.registered_at)} />}
        {!isUnreachable && uptime != null && <InfoCell label="Uptime" value={formatUptime(uptime)} />}
        {!isUnreachable && pending != null && (
          <InfoCell
            label="Unsent logs"
            value={pending > 0 && oldestPending ? `${pending} (since ${formatTime(oldestPending)})` : String(pending)}
            highlight={pending > 500}
            danger={pending > 10_000}
          />
        )}
        {!isUnreachable && disk && (
          <InfoCell
            label="Free disk space"
            value={disk.text}
            highlight={disk.level === 'warning'}
            danger={disk.level === 'critical'}
          />
        )}
        {!isUnreachable && guard && (
          <InfoCell
            label="Storage guard"
            value={guard}
            highlight={guard === 'unknown'}
            danger={guard === 'inactive'}
            good={guard === 'active'}
          />
        )}
        {!isUnreachable && egress && (
          <InfoCell
            label="Egress firewall"
            value={egress}
            highlight={egress === 'unknown'}
            danger={egress === 'inactive'}
            good={egress === 'active'}
          />
        )}
      </div>


      {modules.length > 0 && (
        <div className="border-t border-white/5 pt-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-text-muted">Services</span>
            {!isUnreachable && (
              <span className={`text-[10px] font-mono font-semibold ${
                stopped.length === 0 ? 'text-verdict-benign' : 'text-verdict-suspicious'
              }`}>
                {running.length}/{modules.length}
              </span>
            )}
          </div>
          <div className="flex flex-wrap gap-1.5 [overflow-wrap:anywhere]">
            {modules.map(m => {
              const isRunning = m.status === 'running'
              return (
                <span
                  key={m.name}
                  title={isUnreachable ? `${m.container || m.name} — unknown (sensor unreachable)` : `${m.container || m.name} — ${m.status}`}
                  className={`px-2 py-0.5 rounded-md text-[10px] font-semibold border transition-colors ${
                    isUnreachable
                      ? 'bg-gray-500/8 text-gray-500 border-gray-500/15'
                      : isRunning
                      ? 'bg-verdict-benign/10 text-verdict-benign border-verdict-benign/20'
                      : 'bg-gray-500/10 text-gray-500 border-gray-500/20 line-through decoration-gray-600'
                  }`}
                >
                  {m.name}
                </span>
              )
            })}
          </div>
          {!isUnreachable && stopped.length > 0 && (
            <p className="text-[10px] text-verdict-suspicious/70">
              {stopped.length} stopped: {stopped.map(m => m.name).join(', ')}
            </p>
          )}
        </div>
      )}


      {awaitsFirstContact && (
        <div className="text-[11px] text-text-muted border-t border-white/5 pt-3">
          {status === 'pending'
            ? 'Waiting for its installation. Run the command printed by enroll on the sensor: its token lasts 10 minutes, then the sensor must be enrolled again.'
            : 'Certificate delivered, first health check to come. The manager must be able to reach port 8444 of the sensor.'}
        </div>
      )}

      {modules.length === 0 && !awaitsFirstContact && !isUnreachable && (
        <div className="text-[10px] text-text-muted italic border-t border-white/5 pt-3">
          No module data — waiting for health check
        </div>
      )}

      {!awaitsFirstContact && (
        <Link to={eventsUrl} className="mt-auto text-[11px] font-semibold text-accent hover:text-accent-hover">
          Events of the last 24h →
        </Link>
      )}
    </div>
  )
}

function InfoCell({ label, value, highlight, danger, good }) {
  const tone = danger ? 'text-verdict-malicious font-semibold'
    : highlight ? 'text-verdict-suspicious'
      : good ? 'text-verdict-benign'
        : 'text-text-secondary'
  return (
    <div className="flex flex-col gap-0.5 min-w-0">
      <span className="text-[11px] text-text-muted font-medium">{label}</span>
      <span className={`font-mono text-[11px] truncate ${tone}`} title={String(value)}>{value}</span>
    </div>
  )
}

function formatUptime(seconds) {
  if (!seconds || seconds <= 0) return '—'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d > 0) return `${d}d ${h}h`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m`
}

