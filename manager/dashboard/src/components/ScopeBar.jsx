import { RANGES, useScope } from '../context/ScopeContext'

export default function ScopeBar({ agents }) {
  const { agent, range, setScope } = useScope()
  const ids = [...new Set([...(agents || []).map(a => a.agent_id).filter(Boolean), agent].filter(Boolean))].sort()
  return (
    <div className="flex items-center gap-2 flex-wrap" aria-label="Scope">
      <select
        value={agent}
        onChange={e => setScope({ agent: e.target.value })}
        className="px-2.5 py-1.5 bg-surface-tertiary border border-border rounded-lg text-text-primary text-xs focus:border-accent outline-none transition-colors"
        aria-label="Sensor"
      >
        <option value="">All sensors</option>
        {ids.map(id => <option key={id} value={id}>{id}</option>)}
      </select>
      <div className="flex bg-surface-tertiary rounded-lg border border-border overflow-hidden" role="group" aria-label="Period">
        {RANGES.map(r => (
          <button
            key={r.value}
            onClick={() => setScope({ range: r.value })}
            aria-pressed={range === r.value}
            className={`px-2.5 py-1.5 text-xs font-medium transition-colors ${
              range === r.value ? 'bg-accent/15 text-accent' : 'text-text-muted hover:text-text-secondary hover:bg-surface-hover/30'
            }`}
          >
            {r.label}
          </button>
        ))}
      </div>
    </div>
  )
}
