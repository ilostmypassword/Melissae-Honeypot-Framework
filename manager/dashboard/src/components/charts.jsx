import { useMemo } from 'react'
import { Line, Bar, Doughnut } from 'react-chartjs-2'
import { getLogDateKey, getLogHourKey, PROTOCOL_COLORS } from '../utils'

// Chart components accept raw logs or pre-aggregated timeline buckets: buckets
// carry the same date/hour/protocol/sensor_id fields plus a `count` weight.
const rowWeight = l => l.count || 1

const CHART_ACCENT = '#7f8ea3'
const CHART_GRID = '#1f2935'
const CHART_TEXT = '#8390a0'
const MAX_FILLED_DAYS = 800
const daySpan = (a, b) => (Date.parse(`${b}T00:00:00Z`) - Date.parse(`${a}T00:00:00Z`)) / 86_400_000

const Empty = () => <div className="h-full flex items-center justify-center text-text-muted text-sm italic py-4">No data in this period</div>

const PROTOCOLS = Object.keys(PROTOCOL_COLORS)

const BY_DAY = { mode: 'index', intersect: false }
const pointer = clickable => (event, elements) => {
  event.native.target.style.cursor = clickable && elements.length > 0 ? 'pointer' : 'default'
}


export function DailyChart({ logs, onDayClick }) {
  const { labels, data, fullDates } = useMemo(() => {
    const dayCounts = {}
    for (const l of logs) {
      const day = getLogDateKey(l)
      if (day) dayCounts[day] = (dayCounts[day] || 0) + rowWeight(l)
    }
    const sorted = Object.entries(dayCounts).sort((a, b) => a[0].localeCompare(b[0]))
    if (sorted.length >= 2 && daySpan(sorted[0][0], sorted[sorted.length - 1][0]) <= MAX_FILLED_DAYS) {
      const start = new Date(sorted[0][0] + 'T00:00:00Z')
      const end = new Date(sorted[sorted.length - 1][0] + 'T00:00:00Z')
      const filled = []
      for (let d = new Date(start); d <= end; d.setUTCDate(d.getUTCDate() + 1)) {
        const key = d.toISOString().slice(0, 10)
        filled.push([key, dayCounts[key] || 0])
      }
      return {
        labels: filled.map(f => f[0].slice(5)),
        data: filled.map(f => f[1]),
        fullDates: filled.map(f => f[0]),
      }
    }
    return {
      labels: sorted.map(s => s[0].slice(5)),
      data: sorted.map(s => s[1]),
      fullDates: sorted.map(s => s[0]),
    }
  }, [logs])

  if (labels.length === 0) return <Empty />

  return (
    <Line
      aria-label="Events per day"
      data={{
        labels,
        datasets: [{
          label: 'Events',
          data,
          borderColor: CHART_ACCENT,
          backgroundColor: 'rgba(127, 142, 163, 0.07)',
          borderWidth: 2,
          fill: true,
          cubicInterpolationMode: 'monotone',
          pointRadius: data.length > 30 ? 0 : 3,
          pointBackgroundColor: CHART_ACCENT,
          pointBorderColor: '#0a0e13',
          pointBorderWidth: 2,
          pointHoverRadius: 5,
        }],
      }}
      options={{
        responsive: true,
        maintainAspectRatio: false,
        onClick: (_, elements) => {
          if (elements.length > 0 && onDayClick) onDayClick(fullDates[elements[0].index])
        },
        scales: {
          y: { beginAtZero: true, grid: { color: CHART_GRID }, ticks: { color: CHART_TEXT } },
          x: { grid: { display: false }, ticks: { color: CHART_TEXT, maxRotation: 0, autoSkip: true, maxTicksLimit: 15 } },
        },
        interaction: BY_DAY,
        onHover: pointer(onDayClick),
        plugins: { legend: { display: false } },
      }}
    />
  )
}


export function ActivityChart({ logs, onHourClick }) {
  const hours = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}h`)
  const data = useMemo(() => {
    const counts = new Array(24).fill(0)
    logs.forEach(l => {
      const h = parseInt(getLogHourKey(l).split(':')[0]) || 0
      if (h >= 0 && h < 24) counts[h] += rowWeight(l)
    })
    return counts
  }, [logs])

  return (
    <Bar
      aria-label="Events per hour of the day"
      data={{
        labels: hours,
        datasets: [{
          data,
          backgroundColor: 'rgba(127, 142, 163, 0.20)',
          borderColor: CHART_ACCENT,
          borderWidth: 1,
          borderRadius: 4,
        }],
      }}
      options={{
        responsive: true,
        maintainAspectRatio: false,
        onClick: (_, elements) => {
          if (elements.length > 0 && onHourClick) onHourClick(String(elements[0].index).padStart(2, '0'))
        },
        onHover: pointer(onHourClick),
        scales: {
          y: { beginAtZero: true, grid: { color: CHART_GRID }, ticks: { color: CHART_TEXT } },
          x: { grid: { display: false }, ticks: { color: CHART_TEXT } },
        },
        plugins: { legend: { display: false } },
      }}
    />
  )
}


export function Heatmap({ logs }) {
  const grid = useMemo(() => {
    const data = Array.from({ length: 7 }, () => new Array(24).fill(0))
    for (const l of logs) {
      const day = getLogDateKey(l)
      const hour = getLogHourKey(l)
      if (!day || !hour) continue
      const dow = new Date(day + 'T00:00:00Z').getUTCDay()
      if (isNaN(dow)) continue
      const h = parseInt(hour.split(':')[0]) || 0
      if (h >= 0 && h < 24) data[dow][h] += rowWeight(l)
    }
    return data
  }, [logs])

  const max = Math.max(1, ...grid.flat())
  const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']

  return (
    <div className="overflow-x-auto">
      <div className="min-w-[500px]">
        <div className="flex ml-10 mb-1">
          {Array.from({ length: 24 }, (_, i) => (
            <div key={i} className="flex-1 text-center text-[9px] text-text-muted font-mono">
              {i % 3 === 0 ? `${String(i).padStart(2, '0')}` : ''}
            </div>
          ))}
        </div>
        {grid.map((row, dow) => (
          <div key={dow} className="flex items-center gap-1 mb-0.5">
            <span className="w-9 text-[10px] text-text-muted font-medium text-right shrink-0">{days[dow]}</span>
            <div className="flex flex-1 gap-[1px]">
              {row.map((val, h) => {
                const intensity = Math.sqrt(val / max)
                return (
                  <div
                    key={h}
                    className="flex-1 h-[18px] rounded-[2px] transition-colors"
                    style={{ backgroundColor: val === 0 ? 'rgba(255,255,255,0.018)' : `rgba(127, 142, 163, ${0.08 + intensity * 0.72})` }}
                    title={`${days[dow]} ${String(h).padStart(2, '0')}:00 — ${val} events`}
                  />
                )
              })}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}


export function ProtocolChart({ logs, onClick }) {
  const protocols = PROTOCOLS
  const counts = useMemo(() => {
    const byProtocol = Object.fromEntries(protocols.map(p => [p, 0]))
    for (const log of logs) {
      if (log.protocol in byProtocol) byProtocol[log.protocol] += rowWeight(log)
    }
    return protocols.map(p => byProtocol[p])
  }, [logs, protocols])

  if (counts.every(n => n === 0)) return <Empty />

  return (
    <Doughnut
      aria-label="Events per protocol"
      data={{
        labels: protocols.map(p => p.toUpperCase()),
        datasets: [{ data: counts, backgroundColor: protocols.map(p => PROTOCOL_COLORS[p]), borderColor: '#111820', borderWidth: 2 }],
      }}
      options={{
        responsive: true,
        onClick: (_, elements) => { if (elements.length > 0 && onClick) onClick(protocols[elements[0].index]) },
        onHover: pointer(onClick),
        plugins: {
          legend: {
            position: 'bottom',
            labels: { padding: 10, color: CHART_TEXT, font: { size: 10, weight: '500' }, usePointStyle: true, pointStyle: 'circle' },
          },
        },
      }}
    />
  )
}


export function SensorBarChart({ logs, sensorIds, onSensorClick }) {
  const counts = useMemo(() => {
    const bySensor = Object.fromEntries(sensorIds.map(id => [id, 0]))
    for (const log of logs) {
      if (log.sensor_id in bySensor) bySensor[log.sensor_id] += rowWeight(log)
    }
    return sensorIds.map(id => bySensor[id])
  }, [logs, sensorIds])

  return (
    <Bar
      aria-label="Events per sensor"
      data={{
        labels: sensorIds,
        datasets: [{
          data: counts,
          backgroundColor: 'rgba(127, 142, 163, 0.20)',
          borderColor: CHART_ACCENT,
          borderWidth: 1,
          borderRadius: 6,
        }],
      }}
      options={{
        responsive: true,
        maintainAspectRatio: false,
        onClick: (_, elements) => { if (elements.length > 0 && onSensorClick) onSensorClick(sensorIds[elements[0].index]) },
        onHover: pointer(onSensorClick),
        scales: {
          y: { beginAtZero: true, grid: { color: CHART_GRID }, ticks: { color: CHART_TEXT } },
          x: { grid: { display: false }, ticks: { color: CHART_TEXT, font: { size: 11 } } },
        },
        plugins: { legend: { display: false } },
      }}
    />
  )
}


export function ProtocolTimelineChart({ logs }) {
  const { labels, datasets } = useMemo(() => {
    const dayCounts = {}
    for (const l of logs) {
      const day = getLogDateKey(l)
      if (!day || !l.protocol || !PROTOCOLS.includes(l.protocol)) continue
      if (!dayCounts[day]) dayCounts[day] = {}
      dayCounts[day][l.protocol] = (dayCounts[day][l.protocol] || 0) + rowWeight(l)
    }
    const sortedDays = Object.keys(dayCounts).sort()
    if (sortedDays.length === 0) return { labels: [], datasets: [] }

    const allDays = []
    if (sortedDays.length >= 2 && daySpan(sortedDays[0], sortedDays[sortedDays.length - 1]) > MAX_FILLED_DAYS) {
      allDays.push(...sortedDays)
    } else if (sortedDays.length >= 2) {
      const start = new Date(sortedDays[0] + 'T00:00:00Z')
      const end = new Date(sortedDays[sortedDays.length - 1] + 'T00:00:00Z')
      for (let d = new Date(start); d <= end; d.setUTCDate(d.getUTCDate() + 1)) {
        allDays.push(d.toISOString().slice(0, 10))
      }
    } else {
      const prev = new Date(sortedDays[0] + 'T00:00:00Z')
      prev.setUTCDate(prev.getUTCDate() - 1)
      allDays.push(prev.toISOString().slice(0, 10), sortedDays[0])
    }

    return {
      labels: allDays.map(d => d.slice(5)),
      datasets: PROTOCOLS.filter(p => sortedDays.some(d => dayCounts[d][p])).map(p => ({
        label: p.toUpperCase(),
        data: allDays.map(d => dayCounts[d]?.[p] || 0),
        borderColor: PROTOCOL_COLORS[p],
        backgroundColor: PROTOCOL_COLORS[p] + '15',
        borderWidth: 2,
        fill: false,
        cubicInterpolationMode: 'monotone',
        pointRadius: allDays.length > 30 ? 0 : 2,
        pointHoverRadius: 4,
      })),
    }
  }, [logs])

  if (labels.length === 0) return <Empty />

  return (
    <Line
      aria-label="Events per day and protocol"
      data={{ labels, datasets }}
      options={{
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          y: { beginAtZero: true, grid: { color: CHART_GRID }, ticks: { color: CHART_TEXT } },
          x: { grid: { display: false }, ticks: { color: CHART_TEXT, maxRotation: 0, autoSkip: true, maxTicksLimit: 15 } },
        },
        interaction: BY_DAY,
        plugins: {
          legend: { position: 'bottom', labels: { padding: 8, color: CHART_TEXT, font: { size: 10 }, usePointStyle: true, pointStyle: 'circle' } },
        },
      }}
    />
  )
}
