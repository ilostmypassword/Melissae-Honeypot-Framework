import { useState } from 'react'
import { Link } from 'react-router-dom'
import { diskState, formatNumber, timestampToMs } from '../utils'

const BUFFER_WARN = 10_000
const POLLER_STALE_MS = 5 * 60_000
const DISMISS_KEY = 'melissae.health.dismissed'

export function fleetIssues(sensors, now = Date.now()) {
  const issues = []
  const active = (sensors || []).filter(a => a.status !== 'pending' && a.status !== 'enrolled')
  for (const a of active) {
    const h = a.last_health || {}
    if (a.status === 'unreachable') {
      issues.push({ key: `down:${a.sensor_id}`, level: 'critical', sensor: a.sensor_id, text: `${a.sensor_id} is unreachable` })
      continue
    }
    if (a.status === 'degraded') {
      issues.push({
        key: `push:${a.sensor_id}`, level: 'warning', sensor: a.sensor_id,
        text: `${a.sensor_id} cannot push logs to the manager`,
      })
    }
    const pending = h.buffer?.pending_logs
    if (Number.isFinite(pending) && pending > BUFFER_WARN) {
      issues.push({ key: `buffer:${a.sensor_id}`, level: 'warning', sensor: a.sensor_id, text: `${a.sensor_id} holds ${formatNumber(pending)} unsent logs` })
    }
    const disk = diskState(h.disk)
    if (disk && disk.level !== 'ok') {
      issues.push({ key: `disk:${a.sensor_id}:${disk.level}`, level: disk.level, sensor: a.sensor_id, text: `${a.sensor_id} is low on disk space: ${disk.text} free` })
    }
    if (h.storage_guard === 'inactive' && (h.modules || []).some(m => m.status === 'running')) {
      issues.push({ key: `guard:${a.sensor_id}`, level: 'critical', sensor: a.sensor_id, text: `${a.sensor_id}: storage guard stopped, logs can fill the disk` })
    }
    if (h.egress_firewall?.state === 'inactive') {
      issues.push({ key: `egress:${a.sensor_id}`, level: 'critical', sensor: a.sensor_id, text: `${a.sensor_id}: egress firewall inactive, attacker shells can reach the internet` })
    }
  }
  const lastChecks = active.map(a => timestampToMs(a.last_check)).filter(Number.isFinite)
  if (active.length > 0) {
    const newest = lastChecks.length ? Math.max(...lastChecks) : NaN
    if (!Number.isFinite(newest) || now - newest > POLLER_STALE_MS) {
      issues.push({ key: 'poller', level: 'critical', text: 'Health poller stale: sensor status has not been refreshed for over 5 minutes' })
    }
  }
  return issues
}

export default function HealthBanner({ issues }) {
  const signature = issues.map(i => i.key).sort().join('|')
  const [dismissed, setDismissed] = useState(() => {
    try { return sessionStorage.getItem(DISMISS_KEY) || '' } catch { return '' }
  })
  if (issues.length === 0 || dismissed === signature) return null
  const critical = issues.some(i => i.level === 'critical')
  const dismiss = () => {
    setDismissed(signature)
    try { sessionStorage.setItem(DISMISS_KEY, signature) } catch { /* ignore */ }
  }
  return (
    <div
      role="status"
      className={`flex items-start gap-3 px-4 py-2.5 text-xs border-b ${
        critical
          ? 'bg-verdict-malicious/10 border-verdict-malicious/25 text-verdict-malicious'
          : 'bg-verdict-suspicious/10 border-verdict-suspicious/25 text-verdict-suspicious'
      }`}
    >
      <span className="shrink-0 mt-px" aria-hidden="true">⚠</span>
      <div className="flex-1 min-w-0">
        <span className="font-semibold">Sensor fleet: </span>
        {issues.slice(0, 3).map(i => i.text).join(' · ')}
        {issues.length > 3 && ` · +${issues.length - 3} more`}
      </div>
      <Link to="/sensors" className="shrink-0 font-semibold underline underline-offset-2 hover:opacity-80">Sensors</Link>
      <button onClick={dismiss} className="shrink-0 opacity-70 hover:opacity-100" aria-label="Dismiss until it changes">✕</button>
    </div>
  )
}
