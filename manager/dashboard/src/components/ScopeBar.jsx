import { RANGES, useScope } from '../context/ScopeContext'

export default function ScopeBar({ sensors }) {
  const { sensor, range, setScope } = useScope()
  const ids = [...new Set([...(sensors || []).map(a => a.sensor_id).filter(Boolean), sensor].filter(Boolean))].sort()
  return (
    <div className="flex items-center gap-2 flex-wrap" role="group" aria-label="Scope">
      <select
        value={sensor}
        onChange={e => setScope({ sensor: e.target.value })}
        className="px-2.5 py-1.5 bg-surface-secondary border border-border rounded-lg text-text-primary text-xs focus:border-border-light outline-none transition-colors"
        aria-label="Sensor"
      >
        <option value="">All sensors</option>
        {ids.map(id => <option key={id} value={id}>{id}</option>)}
      </select>
      <div className="flex bg-surface-secondary rounded-lg border border-border p-0.5" role="group" aria-label="Period">
        {RANGES.map(r => (
          <button
            key={r.value}
            onClick={() => setScope({ range: r.value })}
            aria-pressed={range === r.value}
            className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
              range === r.value ? 'bg-surface-hover text-text-primary' : 'text-text-muted hover:text-text-secondary'
            }`}
          >
            {r.label}
          </button>
        ))}
      </div>
    </div>
  )
}
